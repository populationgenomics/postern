"""The hardened isolation core: a bubblewrap-launched sandbox.

`Sandbox` runs a program (or a snippet of Python) under bubblewrap with the
hardened profile: an empty network namespace, a surgical read-only view of the
base system directories plus one writable workspace, `--cap-drop ALL`,
`--new-session` and a seccomp denylist. Every entrypoint runs under the guest's
init, PID 1 of its namespace: the static C init installed with postern, which
adds the ``RLIMIT_NPROC`` fork-bomb backstop and reaps the guest's orphans. The
guest's only channels to the outside are
its hatches: the Unix sockets the caller binds in (`LaunchHatch`,
`ListenerHatch`) and the `postern.tcp.TcpSocketHatch` ports it serves from the
host.

The base system directories come from the host by default, or from a curated
``rootfs`` directory assembled at image-build time, which hides the host userland
entirely. The Python environment the guest runs against is a read-only bind
(`SandboxProfile.with_venv`): there is no egress to install from at run time.

Linux + bubblewrap + unprivileged user namespaces only. :func:`available`
reports whether the runtime can launch here.
"""

from __future__ import annotations

import asyncio
import collections.abc
import contextlib
import dataclasses
import errno
import functools
import json
import os
import pathlib
import queue
import re
import selectors
import shutil
import signal
import socket
import tempfile
import threading
import time
import typing

from postern import _process, _seccomp, _workspace, handlers, tcp

_GUEST_DIR = '/run/postern'
_GUEST_SOCK = f'{_GUEST_DIR}/hatch.sock'  # the unnamed hatch (GrpcHatch) → POSTERN_HATCH
_GUEST_SHIM = f'{_GUEST_DIR}/_guest.py'
_GUEST_INIT = f'{_GUEST_DIR}/init'
_GUEST_STUBS = f'{_GUEST_DIR}/stubs'
_GUEST_WORKSPACE = '/workspace'
_SHIM_SRC = str(pathlib.Path(__file__).with_name('_guest.py'))
# Built into the Linux wheel by setup.py, or by `python -m postern.build_init --in-place`.
_PACKAGED_INIT = pathlib.Path(__file__).with_name('_bin') / 'postern-init'
_PACKAGED_LAUNCH = pathlib.Path(__file__).with_name('_bin') / 'postern-launch'
_PACKAGED_LISTEN = pathlib.Path(__file__).with_name('_bin') / 'postern-listen'
# Where the launch puts the descriptors bwrap reads, in this order, and with a
# handoff to make the init's hold after them; postern-launch closes every one above.
_INFO_SLOT = _process.FIRST_INHERITED
_SECCOMP_SLOT = _INFO_SLOT + 1
# The largest uid or gid: one more is (uid_t)-1, which the set*id calls read as "unchanged".
_MAX_ID = 0xFFFFFFFE
_MOUNTINFO = '/proc/self/mountinfo'
_CGROUP_FSTYPES = frozenset({'cgroup', 'cgroup2'})
# Where postern._stream_connect is bound for a hatch that sets guest_connector.
GUEST_CONNECT = f'{_GUEST_DIR}/connect.py'
_CONNECT_SRC = str(pathlib.Path(__file__).with_name('_stream_connect.py'))
_SYSTEM_DIRS = ('/usr', '/lib', '/lib64', '/bin', '/sbin')
# A hatch name is both a path component under /run/postern and the tail of an
# environment variable: '/' or '..' would bind the socket elsewhere, and 'a-b' and
# 'a_b' collide on POSTERN_HATCH_A_B while looking distinct.
_GUEST_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_SUN_PATH_MAX = 108  # sizeof(struct sockaddr_un.sun_path) on Linux

# bwrap's fresh `--proc /proc` discards the read-only /proc mask the container
# runtime applied. A guest whose kernel uid maps to root then owns root's global
# sysctls (0644) and can write them with no capability and no blocked syscall —
# writing `core_pattern` is arbitrary code execution as root in the initial
# namespace. Each path is re-bound read-only over *itself* with `--ro-bind-try`,
# so a write is EROFS and a path absent on this kernel is skipped rather than
# fatal. Read-only suffices: the info-leak reads (/proc/kcore, keyrings) need
# CAP_SYS_RAWIO or ownership the cap-dropped guest does not have.
_PROC_RO_PATHS = (
    '/proc/sys',
    '/proc/sysrq-trigger',
    '/proc/irq',
    '/proc/bus',
    '/proc/fs',
    '/proc/acpi',
    '/proc/scsi',
    '/proc/kcore',
    '/proc/keys',
    '/proc/latency_stats',
    '/proc/timer_list',
    '/proc/sched_debug',
)


class LaunchHatch(typing.Protocol):
    """A hatch that serves each launch itself, on a Unix socket `Sandbox` places and restricts.

    `postern.grpc.GrpcHatch` is one. It holds configuration and no listener, so
    one object serves any number of launches at once. An optional ``guest_name``
    attribute binds it at ``/run/postern/<name>.sock`` and exports
    ``$POSTERN_HATCH_<NAME>``; without one it is the unnamed singleton at
    ``$POSTERN_HATCH``.
    """

    def serving(self, socket_path: str, launch_token: bytes) -> contextlib.AbstractContextManager[object]:
        """Bind ``socket_path`` and serve the launch for the block, removing the socket on the way out.

        ``socket_path`` is in a directory only the controller can enter. The socket's
        mode and owner are the caller's to set once the block is entered.
        """
        ...


class ListenerHatch(typing.Protocol):
    """A hatch that is a named Unix socket in the guest, which a handler serves: `postern.unix.UnixSocketHatch`.

    `Sandbox` binds the socket for each launch, at ``/run/postern/<guest_name>.sock``
    in the guest (``$POSTERN_HATCH_<NAME>``), and hands its listener to ``handler``
    once bwrap has set the sandbox up. An optional ``guest_connector`` attribute
    binds `postern._stream_connect` at ``$POSTERN_CONNECT`` so the guest can splice
    a command's stdio to the socket.
    """

    @property
    def guest_name(self) -> str: ...

    @property
    def handler(self) -> collections.abc.Callable[[handlers.Handoff], None]: ...

    @property
    def backlog(self) -> int: ...


_BoundHatch = LaunchHatch | ListenerHatch
_AnyHatch = LaunchHatch | ListenerHatch | tcp.TcpSocketHatch


def _per_launch(hatch: _BoundHatch) -> LaunchHatch | None:
    """``hatch`` if it serves each launch itself, else None."""
    return typing.cast('LaunchHatch', hatch) if callable(getattr(hatch, 'serving', None)) else None


def _checked_hatch(hatch: object) -> _AnyHatch:
    """``hatch``, if it is of a kind a sandbox can open.

    Raises:
        TypeError: If it is not.
    """
    handed = callable(getattr(hatch, 'handler', None)) and isinstance(getattr(hatch, 'guest_name', None), str)
    if isinstance(hatch, tcp.TcpSocketHatch) or callable(getattr(hatch, 'serving', None)) or handed:
        return typing.cast('_AnyHatch', hatch)
    raise TypeError(f'hatch takes a GrpcHatch, a UnixSocketHatch or a TcpSocketHatch, got {hatch!r}')


@dataclasses.dataclass
class _Pending:
    """One socket hatch's handoff for one launch, made once bwrap has set the sandbox up.

    Attributes:
        handler: What the handoff is made to.
        name: A Unix socket hatch's name, else None.
        guest_port: A TCP socket hatch's port, else None.
        listener: A Unix socket hatch's listener, bound before bwrap starts, until
            its handoff takes it. A TCP one's is opened in the guest's network
            namespace, which does not exist until then.
    """

    handler: collections.abc.Callable[[handlers.Handoff], None]
    name: str | None = None
    guest_port: int | None = None
    listener: socket.socket | None = None


def _close_unhanded(handoffs: collections.abc.Iterable[_Pending]) -> None:
    """Close each listener no handoff took, as for a launch that failed before its handlers were called."""
    for each in handoffs:
        if each.listener is not None:
            each.listener.close()


def validate_guest_name(name: str) -> str:
    """Check a hatch name is usable as a path component and an env-var tail.

    Args:
        name: The candidate hatch name.

    Returns:
        ``name`` unchanged.

    Raises:
        ValueError: If ``name`` is not a Python identifier, or its guest socket
            path would not fit in a ``sockaddr_un`` — a capability the guest could
            never ``connect()`` to.
    """
    if not _GUEST_NAME_RE.match(name):
        raise ValueError(f'hatch name {name!r} must be a Python identifier (letters, digits, underscore)')
    if len(f'{_GUEST_DIR}/{name}.sock') >= _SUN_PATH_MAX:
        raise ValueError(f'hatch name {name!r} is too long: {_GUEST_DIR}/<name>.sock must fit in {_SUN_PATH_MAX} bytes')
    return name


def guest_socket_path(name: str) -> str:
    """Where a hatch named ``name`` is bound inside the sandbox."""
    return f'{_GUEST_DIR}/{validate_guest_name(name)}.sock'


def guest_env_var(name: str) -> str:
    """The environment variable naming a hatch named ``name`` inside the sandbox."""
    return f'POSTERN_HATCH_{validate_guest_name(name).upper()}'


def _guest_name(hatch: _BoundHatch) -> str | None:
    """A named hatch's name, or None for the unnamed singleton."""
    name = getattr(hatch, 'guest_name', None)
    return validate_guest_name(name) if name is not None else None


def _wants_connector(hatch: _BoundHatch) -> bool:
    """Whether ``hatch``'s guest side needs the stdio↔UDS connector bound in."""
    return bool(getattr(hatch, 'guest_connector', False))


def _hatch_paths(hatch: _BoundHatch) -> tuple[str, str]:
    """The ``(guest socket path, guest env var)`` pair for one hatch.

    The single place a hatch's guest-side contract is decided.
    """
    name = _guest_name(hatch)
    if name is None:
        return _GUEST_SOCK, 'POSTERN_HATCH'
    return guest_socket_path(name), guest_env_var(name)


def available() -> bool:
    """Whether a sandbox can launch here (bubblewrap present on the PATH)."""
    return shutil.which('bwrap') is not None


class IsolationError(RuntimeError):
    """A load-bearing control cannot be enforced here.

    Raised by :meth:`Sandbox.verify`, so a controller can refuse to serve rather than
    run untrusted code with weaker isolation than intended; by a launch with no
    guest init or launcher, whose launcher fails before bwrap runs, or on a glibc
    whose ``posix_spawn`` forks; by a launch that could not hold the guest's
    init by pidfd, without which a stop could not be sure of reaching it; and by a
    launch whose workspace would bind a cgroupfs in writable. Raised when a
    :class:`Sandbox` is built, and by a launch, if the profile sets ``host_uid``
    and the controller is not root, which alone can apply it.
    """


@dataclasses.dataclass
class SandboxProfile:
    """The hardened bubblewrap profile. Defaults are the secure baseline.

    Attributes:
        workspace: Host directory bound read-write at ``/workspace`` (the guest's
            cwd), persisting for the Sandbox's lifetime. Read, pack or restore it
            through :meth:`Sandbox.accessor` rather than ``os``/``tarfile``
            directly, so a guest-planted symlink or special file is never followed
            out of the tree. ``None`` makes the Sandbox create a private temp dir,
            removed on ``close()``. A launch raises :class:`IsolationError` for one
            that is on a cgroupfs or has one mounted beneath it.
        rootfs: A curated base directory whose ``/usr``, ``/lib`` … are bound as
            the guest's system dirs. ``None`` binds the *host's* system dirs,
            exposing the host userland read-only.
        python: The guest's interpreter argv0 (an absolute path when it lives in
            a bound venv): what :meth:`Sandbox.run_python` runs the shim on, and
            what :func:`postern.unix.git_url` runs the connector on.
        ro_binds: Extra ``(host, guest)`` read-only binds beyond the base system
            dirs, mapped to ``--ro-bind-try``: a missing source is skipped
            silently, so use these only for binds the guest can do without.
        required_ro_binds: ``(host, guest)`` read-only binds mapped to
            ``--ro-bind``, so a missing source is a launch failure rather than a
            silent skip that surfaces later as a confusing in-guest ``ENOENT``.
            Use these for a bind the guest cannot run without — e.g. a host
            directory carrying a tool's inputs, or a venv (see :meth:`with_venv`).
        stubs: Importable modules to inject at ``/run/postern/stubs`` (prepended to
            the guest's ``PYTHONPATH``) — a directory, or a list of files, so a
            shared rootfs can carry the heavy base while the per-agent gRPC stubs
            bind in selectively.
        env: Environment for the guest (``--clearenv`` wipes everything first).
        seccomp: Load the syscall denylist.
        cgroup_namespace: Unshare the cgroup namespace. ``True`` (default)
            requires it: a kernel that cannot provide one is a launch failure.
            ``False`` leaves the guest in the controller's and never attempts one, for
            a kernel that has none to give. The guest then reads the controller's
            cgroup path in ``/proc/self/cgroup``, and gains no reach over cgroups:
            it has no cgroupfs to write, since a launch refuses to bind one in
            writable whatever this is set to.
        rlimit_nproc: Per-run process-count cap (fork-bomb backstop), applied by
            the guest init.
        rlimit_as: Per-process address-space cap in bytes, applied by the guest
            init (by the shim, once its interpreter is up, for
            :meth:`Sandbox.run_python`). ``None`` leaves it unlimited. It bounds one process, not the
            guest's total memory; a cgroup ``memory.max`` at the deploy layer is
            the real bound.
        guest_uid: The uid the guest's processes have in the sandbox's user
            namespace (``--uid``); ``host_uid`` is theirs in the host's. Defaults
            to ``65534`` (nobody), so the guest holds no capabilities inside it
            and a root controller still drops to a non-root real uid if the user
            namespace fails to materialise. A caller-owned ``workspace`` is
            chmod'd sticky world-writable (``0o1777``) at launch so the non-root
            guest can write it while the sticky bit stops it replacing files it
            does not own. ``None`` runs the guest as uid 0 inside the userns.
        guest_gid: gid the guest runs as (``--gid``). Defaults to ``65534``.
            ``None`` leaves the gid unset.
        host_uid: The uid the guest's processes have in the host's user namespace,
            as ``guest_uid`` is the one they have in the sandbox's. bwrap maps
            ``guest_uid`` onto its own real uid, so this is also the uid bwrap runs
            as. ``None`` (default) is the controller's own: a root controller's
            guest then has kernel uid 0, which owns root's files by DAC. Setting it
            makes a root controller drop bwrap to that uid, so the guest's kernel
            uid owns none of them. Any uid works as root, with no
            ``newuidmap``/``/etc/subuid``; a dedicated uid that owns no host file
            is the tightest mapping. It is not the default because the deploy must
            then make every bind source — the workspace *and its parents*, the
            hatch socket's dir, the rootfs, and the files postern binds from its
            own install (the packaged init, ``run_python``'s shim, a Unix socket
            hatch's connector), which a ``0700`` home directory above a virtualenv
            would hide — reachable by ``host_uid``. Setting it always asks for
            the drop, which sets the gid and clears the supplementary groups as
            well, and only a root controller can do that: under any other, its
            own uid included, building a :class:`Sandbox` from the profile
            raises :class:`IsolationError`. It must be 1 to 4294967294, and the
            gid it pairs with 0 to 4294967294.
        host_gid: The gid those processes have in the host's user namespace when
            ``host_uid`` is applied. ``None`` reuses ``guest_gid``, and ``None``
            for that too keeps the controller's gid.
    """

    workspace: pathlib.Path | None = None
    rootfs: pathlib.Path | None = None
    python: str = 'python3'
    ro_binds: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    required_ro_binds: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    stubs: str | os.PathLike[str] | collections.abc.Sequence[str | os.PathLike[str]] | None = None
    env: dict[str, str] = dataclasses.field(default_factory=lambda: {'PATH': '/usr/local/bin:/usr/bin:/bin'})
    seccomp: bool = True
    cgroup_namespace: bool = True
    rlimit_nproc: int = 1024
    rlimit_as: int | None = None
    guest_uid: int | None = 65534
    guest_gid: int | None = 65534
    host_uid: int | None = None
    host_gid: int | None = None

    @classmethod
    def with_venv(cls, venv: str | pathlib.Path, **kwargs: typing.Any) -> SandboxProfile:  # noqa: ANN401 — passthrough
        """A profile that binds ``venv`` read-only and runs its interpreter.

        The venv is bound at its own path so the interpreter's ``pyvenv.cfg`` /
        ``site.py`` resolution finds its site-packages unchanged. The bind is
        strict (``required_ro_binds``): a missing venv is a launch failure, not a
        ``run_python`` that dies later on an unresolvable interpreter.

        Args:
            venv: The venv root on the host.
            **kwargs: Any other :class:`SandboxProfile` field; ``required_ro_binds``
                is extended rather than replaced.
        """
        path = pathlib.Path(venv).resolve()
        binds = [*kwargs.pop('required_ro_binds', []), (str(path), str(path))]
        return cls(python=str(path / 'bin' / 'python'), required_ro_binds=binds, **kwargs)


def bwrap_env() -> dict[str, str]:
    """Environment for the *bwrap process itself* — scrubbed to PATH alone.

    ``--clearenv``/``--setenv`` define the *guest's* environment and do not touch
    bwrap's own process image. bwrap runs at the guest's uid (``--uid`` applies to
    it too), so any secret it inherited from the controller is a same-uid environ read
    away for a guest that can see bwrap's ``/proc`` entry. ``--as-pid-1`` keeps
    bwrap out of the guest's PID namespace; scrubbing here means that is not the
    only thing standing between the controller's environment and the guest. Only
    ``PATH`` survives, so a bare ``bwrap`` still resolves.
    """
    return {'PATH': os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin')}


def bwrap_credentials(profile: SandboxProfile, euid: int) -> list[str]:
    """``postern-launch`` flags to run bwrap at a non-root real uid (opt-in).

    bwrap maps the guest's ``--uid`` onto its own real uid, so a root bwrap gives
    the guest kernel uid 0, which owns root's files by DAC. A non-root bwrap makes
    a re-exposed root-owned surface unwritable by ownership as well as by the
    ``/proc/sys`` mask. The launcher drops root's supplementary groups too.

    Args:
        profile: The profile whose ``host_uid``/``host_gid`` decide the drop.
        euid: The controller's effective uid; a drop is only possible from 0.

    Returns:
        ``--uid``, and ``--gid`` when there is one, or ``[]`` for no drop, which
        is the default: a bwrap at another uid must still be able to reach every
        bind source — the workspace *and its parents*, the hatch socket's
        directory, the rootfs, the init — or the launch fails with
        ``Permission denied``.

    Raises:
        IsolationError: If ``host_uid`` is set and ``euid`` is not 0. Only root
            can change uid, and bwrap at the controller's own uid, gid and groups
            is not what the profile asks for.
    """
    if profile.host_uid is None:
        return []
    if euid != 0:
        raise IsolationError(
            f'SandboxProfile.host_uid={profile.host_uid} needs a root controller to drop bwrap to it; '
            f'this one runs at uid {euid}'
        )
    flags = ['--uid', str(profile.host_uid)]
    gid = profile.host_gid if profile.host_gid is not None else profile.guest_gid
    if gid is not None:
        flags += ['--gid', str(gid)]
    return flags


def build_base_argv(profile: SandboxProfile, seccomp_fd: int | None) -> list[str]:
    """The bwrap flags for ``profile`` (excluding the trailing ``-- argv``)."""
    root = str(profile.rootfs) if profile.rootfs is not None else ''
    if profile.cgroup_namespace:
        # --unshare-all makes the user and cgroup namespaces best-effort
        # (--unshare-user-try/--unshare-cgroup-try): without a user namespace bwrap
        # continues silently and the guest runs as real root. Listing them strict makes
        # that a launch failure. --unshare-all still supplies the strict ipc/pid/net/uts.
        argv = ['bwrap', '--unshare-all', '--unshare-user', '--unshare-cgroup']
    else:
        # Each namespace by name: --unshare-all's --unshare-cgroup-try would unshare
        # the cgroup namespace wherever the kernel offers one.
        argv = ['bwrap', '--unshare-user', '--unshare-ipc', '--unshare-pid', '--unshare-net', '--unshare-uts']
    argv += ['--new-session', '--cap-drop', 'ALL', '--die-with-parent', '--clearenv']
    # Without --as-pid-1 bwrap stays resident as PID 1 of the guest's namespace,
    # at the guest's own uid, so its /proc/1 (cmdline, maps, mem) is readable from
    # inside. The guest's init is PID 1 instead.
    argv += ['--as-pid-1']
    if profile.guest_uid is not None:
        argv += ['--uid', str(profile.guest_uid)]
    if profile.guest_gid is not None:
        argv += ['--gid', str(profile.guest_gid)]
    for d in _SYSTEM_DIRS:
        # /usr is mandatory; the rest are -try so a path absent on this base
        # (e.g. /lib64) is skipped rather than fatal.
        flag = '--ro-bind' if d == '/usr' else '--ro-bind-try'
        argv += [flag, root + d, d]
    argv += ['--ro-bind-try', root + '/etc/ld.so.cache', '/etc/ld.so.cache']
    argv += _caller_ro_binds(profile)
    argv += ['--proc', '/proc', '--dev', '/dev']
    # Must come after --proc: it re-masks what the fresh procfs re-exposed.
    for path in _PROC_RO_PATHS:
        argv += ['--ro-bind-try', path, path]
    # An in-sandbox mountpoint, not a host path; 1777 is what a non-root guest
    # needs and what a real /tmp has.
    argv += ['--perms', '1777', '--tmpfs', '/tmp']  # noqa: S108
    if profile.workspace is not None:
        argv += ['--bind', str(profile.workspace), _GUEST_WORKSPACE]
    else:
        argv += ['--perms', '1777', '--tmpfs', _GUEST_WORKSPACE]
    argv += ['--chdir', _GUEST_WORKSPACE]
    env = dict(profile.env)
    if profile.stubs is not None:
        argv += _stub_binds(profile.stubs)
        prior = env.get('PYTHONPATH')
        env['PYTHONPATH'] = _GUEST_STUBS if not prior else f'{_GUEST_STUBS}:{prior}'
    for key, val in env.items():
        argv += ['--setenv', key, val]
    if seccomp_fd is not None:
        argv += ['--seccomp', str(seccomp_fd)]
    return argv


def _caller_ro_binds(profile: SandboxProfile) -> list[str]:
    """Bwrap flags for the profile's caller-supplied read-only binds.

    ``ro_binds`` map to ``--ro-bind-try`` (a missing source is skipped);
    ``required_ro_binds`` map to ``--ro-bind`` (a missing source fails the launch).
    """
    argv: list[str] = []
    for host, guest in profile.ro_binds:
        argv += ['--ro-bind-try', host, guest]
    for host, guest in profile.required_ro_binds:
        argv += ['--ro-bind', host, guest]
    return argv


def _stub_binds(
    stubs: str | os.PathLike[str] | collections.abc.Sequence[str | os.PathLike[str]],
) -> list[str]:
    """Bwrap flags injecting importable stubs at ``/run/postern/stubs``.

    A directory is bound whole; a sequence of files is bound each to its basename
    under the stubs dir.
    """
    if isinstance(stubs, (str, os.PathLike)):
        return ['--ro-bind', os.fspath(stubs), _GUEST_STUBS]
    binds: list[str] = []
    for entry in stubs:
        path = os.fspath(entry)
        binds += ['--ro-bind', path, f'{_GUEST_STUBS}/{pathlib.Path(path).name}']
    return binds


_T = typing.TypeVar('_T')

# How long a launch waits for bwrap to report the init's pid, and with a handoff to
# make as long again for the init to say that it runs. bwrap writes the pid once it has
# cloned the guest and execs the init once it has set the sandbox up, each within
# milliseconds; one that fails first closes the channel, so this bounds only a
# bwrap that hangs.
_INFO_TIMEOUT_S = 30.0
# How long postern-listen may take to open a launch's ports: a few syscalls each,
# so this bounds only a hung process.
_LISTEN_TIMEOUT_S = 10.0
# What postern-listen sends at most, as its MAX_PORTS; and its status for a guest that has exited, as its EXIT_GONE.
_MAX_PORTS = 64
_LISTEN_GUEST_GONE = 3


class _Job(typing.Generic[_T]):
    """One call run on another thread, and the hand-off of its result.

    The result goes to the caller, or to ``discard`` if the caller stopped waiting
    first, so something the call started is never left without an owner. The call
    itself cannot be interrupted: a ``KeyboardInterrupt`` reaches only the main
    thread.
    """

    def __init__(self, fn: collections.abc.Callable[[], _T], discard: collections.abc.Callable[[_T], None]) -> None:
        self._fn = fn
        self._discard = discard
        self._lock = threading.Lock()
        self._done = threading.Event()
        self._abandoned = False
        self._value: _T | None = None
        self._error: BaseException | None = None

    def run(self) -> None:
        """Run the call, on the thread meant for it. An error in it goes to the caller."""
        try:
            value = self._fn()
        except BaseException as exc:  # noqa: BLE001 — re-raised in the caller
            self._error = exc
            self._done.set()
            return
        with self._lock:
            abandoned = self._abandoned
            self._value = value
            self._done.set()
        if abandoned:
            self._discard(value)

    def result(self) -> _T:
        """Wait for the call, and return its result or raise its error.

        Interrupted while waiting (a ``KeyboardInterrupt``), the result is discarded
        here if it has arrived, or by :meth:`run` when it does. Once this returns,
        the result is the caller's: an interrupt in the few bytecodes before the
        caller has bound it is beyond reach.
        """
        try:
            self._done.wait()
        except BaseException:
            self.abandon()
            raise
        if self._error is not None:
            raise self._error
        return typing.cast('_T', self._value)

    def abandon(self) -> None:
        """Give the result up: it is discarded here if it has arrived, or by :meth:`run` when it does."""
        with self._lock:
            self._abandoned = True
            arrived = self._done.is_set() and self._error is None
        if arrived:
            self._discard(typing.cast('_T', self._value))


class _Spawner:
    """Spawns every bwrap from one long-lived thread.

    bwrap's ``--die-with-parent`` is ``PR_SET_PDEATHSIG``, which fires when the
    *thread* that created bwrap exits, not the process. Spawned from a caller or
    pool thread, a guest would die when that thread finished.

    Only the spawn belongs here, and whatever must follow it before anything else
    can touch the child: one launch waiting on bwrap would hold up every other.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queue: queue.SimpleQueue[collections.abc.Callable[[], None]] = queue.SimpleQueue()
        self._thread: threading.Thread | None = None

    def reset_after_fork(self) -> None:
        """Start afresh in a forked child, which has a copy of this object and not its thread.

        A fork copies the lock as it stood, and another thread may have held it: it
        would stay held here, where nothing can release it, and every launch would
        wait on it for good. A spawn still queued is the parent's to run, and the
        spawning thread is the parent's too.
        """
        self._lock = threading.Lock()
        self._queue = queue.SimpleQueue()
        self._thread = None

    def call(self, fn: collections.abc.Callable[[], _T], discard: collections.abc.Callable[[_T], None]) -> _T:
        """Run ``fn`` on the spawning thread and return its result, or raise its error.

        Args:
            fn: The spawn.
            discard: Releases ``fn``'s result if the caller is interrupted before
                receiving it.
        """
        job = _Job(fn, discard)
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._serve, name='postern-spawner', daemon=True)
                self._thread.start()
        self._queue.put(job.run)
        return job.result()

    def _serve(self) -> None:
        # Inherited by bwrap and, across its exec, by the guest init. The init is
        # PID 1 of its namespace, so the kernel drops a SIGTERM it has no handler for
        # yet — a Process.terminate() just after start, while the init is still
        # starting up. Blocked, the SIGTERM is held pending until the init takes it.
        # bwrap ignores SIGTERM as a result; postern stops it with SIGKILL, and a
        # cgroup- or group-wide SIGTERM reaches the init directly.
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
        while True:
            self._queue.get()()


# Process-wide, not per Sandbox: the thread must outlive every guest it launched,
# and the only lifetime that does so is the controller process's.
_spawner = _Spawner()
os.register_at_fork(after_in_child=_spawner.reset_after_fork)


def _read_init_pid(info_fd: int) -> int | None:
    """The guest init's host pid, from bwrap's ``--info-fd`` JSON, or None.

    Reads only until the JSON object is complete rather than to EOF: whether bwrap
    closes the descriptor after writing is not something to depend on.

    Returns:
        The pid, or None if bwrap closed the pipe without reporting one, which it
        does only when it fails before starting the guest.

    Raises:
        IsolationError: If postern-launch reports its own failure there, before
            bwrap ran, or the report is malformed or does not arrive in time.
    """
    deadline = time.monotonic() + _INFO_TIMEOUT_S
    buffer = b''
    with selectors.DefaultSelector() as selector:
        selector.register(info_fd, selectors.EVENT_READ)
        while (remaining := deadline - time.monotonic()) > 0:
            if not selector.select(remaining):
                continue
            chunk = os.read(info_fd, 4096)
            if not chunk:
                if buffer:
                    raise IsolationError(f'bwrap --info-fd report is truncated: {buffer!r}')
                return None
            buffer += chunk
            try:
                report = json.loads(buffer)
            except ValueError:
                continue  # not complete yet
            if isinstance(report, dict) and isinstance(report.get('postern-launch'), str):
                raise IsolationError(f'postern-launch: {report["postern-launch"]}')
            pid = report.get('child-pid') if isinstance(report, dict) else None
            if not isinstance(pid, int):
                raise IsolationError(f'bwrap --info-fd report has no child-pid: {buffer!r}')
            return pid
    raise IsolationError(f'bwrap did not report the guest init within {_INFO_TIMEOUT_S}s')


def _status_field(pid: int | str, field: str) -> int:
    """An integer field (``Pid``, ``PPid``) of ``/proc/<pid>/status``.

    Raises:
        FileNotFoundError: If ``pid`` does not exist in this ``/proc``.
        IsolationError: If the status has no such field.
    """
    for line in pathlib.Path(f'/proc/{pid}/status').read_text().splitlines():
        name, _, value = line.partition(':')
        if name == field:
            return int(value.split()[0])
    raise IsolationError(f'/proc/{pid}/status has no {field} line')


def _hold_init(info_fd: int, bwrap_pid: int) -> tuple[int, int] | None:
    """The ``(pid, pidfd)`` of the guest init bwrap reports on ``info_fd``, or None if no init is running.

    The pid is checked to name bwrap's child once the pidfd is open: bwrap reaps
    the init before it exits itself, so by the time the pid is read it may have
    been recycled. The check reads ``/proc`` and then confirms through the pidfd
    that the process is alive; alive, the pid cannot have changed hands in
    between, so the ``/proc`` entry was its. Only the pidfd decides that the init
    has exited: a process alive but not shown as bwrap's child is one this cannot
    vouch for, and fails closed.

    Returns:
        The pid and a pidfd on it, or None if bwrap started no init or it has
        already exited.

    Raises:
        IsolationError: If bwrap's report is unusable, the pidfd cannot be opened,
            or ``/proc`` does not show the live process as bwrap's child. The
            process is SIGKILLed first: it is the init in all but a pid
            recycled in the moments since bwrap reported it, while it was still
            being set up.
    """
    pid = _read_init_pid(info_fd)
    if pid is None:
        return None
    try:
        pidfd = _process.pidfd_open(pid)
    except ProcessLookupError:
        return None
    except OSError as exc:
        raise IsolationError(f'cannot open a pidfd on the guest init: {exc}') from exc
    try:
        try:
            parent: int | None = _status_field(pid, 'PPid')
        except (FileNotFoundError, ProcessLookupError):
            # Hidden from this /proc (hidepid), or the init has exited: ESRCH if
            # bwrap reaped it between the open and the read.
            parent = None
        try:
            _process.pidfd_signal(pidfd, 0)
        except ProcessLookupError:
            os.close(pidfd)
            return None
        if parent != bwrap_pid:
            with contextlib.suppress(ProcessLookupError):
                _process.pidfd_signal(pidfd, signal.SIGKILL)
            shown = 'no such process' if parent is None else f'parent {parent}'
            raise IsolationError(
                f'cannot confirm that pid {pid} is the guest init: /proc shows {shown}, not bwrap ({bwrap_pid})'
            )
    except BaseException:
        os.close(pidfd)
        raise
    return pid, pidfd


def _require_init_control() -> None:
    """Raise unless a guest init can be held and identified here: stopping a run depends on it.

    Raises:
        IsolationError: If pidfds do not work (off Linux, before 5.3, or under a
            seccomp profile blocking ``pidfd_open`` or ``pidfd_send_signal``), or
            ``/proc`` belongs to another pid namespace than this process's, so the
            init's pid could not be checked against it.
    """
    try:
        pidfd = _process.pidfd_open(os.getpid())
        try:
            _process.pidfd_signal(pidfd, 0)
        finally:
            os.close(pidfd)
    except OSError as exc:
        raise IsolationError(f'pidfds are unavailable, so a run could not be reliably stopped: {exc}') from exc
    try:
        shown: int | None = _status_field('self', 'Pid')
    except FileNotFoundError:
        shown = None  # no /proc, or one in which this process does not appear
    if shown != os.getpid():
        raise IsolationError(
            f"/proc does not belong to this process's pid namespace (its self is {shown}, not {os.getpid()}), "
            'so the guest init could not be identified'
        )


def _init_runs(hold: socket.socket) -> bool:
    """Wait for the guest's init to say on ``hold`` that it runs, which it does once bwrap has set the sandbox up.

    Returns:
        True once the init's byte arrives. False if every other end of ``hold``
        closed without it, so no byte can follow. Then bwrap could not set the
        sandbox up and reports why itself, or the init ended before it wrote: one
        that was killed, or one built before ``--hold`` existed, which exits with
        its usage error.

    Raises:
        IsolationError: If neither happens in time.
    """
    hold.settimeout(_INFO_TIMEOUT_S)
    try:
        return hold.recv(1) != b''
    except TimeoutError as exc:
        raise IsolationError(f'bwrap did not start the guest init within {_INFO_TIMEOUT_S}s') from exc


def _spawn(
    cmd: list[str],
    entrypoint: list[str],
    *,
    seccomp_fd: int | None,
    profile: SandboxProfile,
    handoffs: collections.abc.Sequence[_Pending],
    launch_token: bytes,
    resources: contextlib.ExitStack,
) -> _process.Launch:
    """Start bwrap and take hold of the guest's init. Not on the caller's thread: see :class:`_Job`.

    ``cmd`` is the bwrap command line up to its ``--``, with ``cmd[0]`` bwrap
    itself and any ``--seccomp`` naming :data:`_SECCOMP_SLOT`, where ``seccomp_fd``
    lands; ``--info-fd`` is added here. ``entrypoint`` is the command line of the
    guest's init, which bwrap execs once it has set the sandbox up.

    With ``handoffs`` to make, ``--hold`` is added to the init's command line.
    bwrap reports the init's pid before it sets anything up, so the pid does not
    say that the sandbox exists; the init's byte on the hold does. Only then does
    :func:`_hand_off` call each socket hatch's handler with its listener and
    ``launch_token``, each handoff going on ``resources``, and only after that is
    the init told to start the command. A launch that bwrap cannot set up starts no
    init: no handler is called, and bwrap reports why, as it does with no handoff
    to make.

    On any failure, whatever was started is killed before this raises — except an
    init that could not be held, which only killing bwrap can reach: one already
    past ``--die-with-parent`` dies with it, one not yet past it does not. Only
    descriptor exhaustion gets that far, with pidfds known to work.

    Raises:
        IsolationError: If the init cannot be held by a pidfd, and so could not be
            reliably stopped; this install carries no launcher, or it cannot be
            started or reports its own failure; glibc's ``posix_spawn`` forks; the
            profile sets ``host_uid`` and this process is not root; or, with
            ``handoffs``, bwrap neither starts the init nor fails in time.
        ChildProcessError: If something else in this process reaped bwrap.
        Exception: Whatever a handler raises, unchanged.
        OSError: If the info pipe or, with ``handoffs``, the hold socket cannot be made.
        RuntimeError: If ``cmd[0]`` is not on the launch's ``PATH``.
    """
    _require_init_control()
    _require_spawn_without_fork()
    launcher = _launcher_path()
    env = bwrap_env()
    bwrap = shutil.which(cmd[0], path=env['PATH'])
    if bwrap is None:
        raise RuntimeError(f'{cmd[0]} not found on PATH ({env["PATH"]})')
    with contextlib.ExitStack() as our_ends:
        with contextlib.ExitStack() as childs_ends:
            info_read, info_write = os.pipe()
            our_ends.callback(os.close, info_read)
            childs_ends.callback(os.close, info_write)
            inherit = [fd for fd in (info_write, seccomp_fd) if fd is not None]
            hold: socket.socket | None = None
            hold_flag: list[str] = []
            if handoffs:
                hold, inits_end = socket.socketpair()
                our_ends.enter_context(hold)
                childs_ends.enter_context(inits_end)
                hold_flag = ['--hold', str(_process.FIRST_INHERITED + len(inherit))]
                inherit.append(inits_end.fileno())
            argv = [
                launcher,
                '--close-from',
                str(_process.FIRST_INHERITED + len(inherit)),
                '--error-fd',
                str(_INFO_SLOT),
                *bwrap_credentials(profile, os.geteuid()),
                '--',
                bwrap,
                '--info-fd',
                str(_INFO_SLOT),
                *cmd[1:],
                '--',
                entrypoint[0],
                *hold_flag,
                *entrypoint[1:],
            ]
            try:
                launch = _spawner.call(
                    functools.partial(_process.spawn, launcher, argv, env=env, inherit=inherit),
                    _process.Launch.discard,
                )
            except ChildProcessError:
                raise  # the process's own child handling, not the platform's isolation
            except OSError as exc:
                raise IsolationError(f'cannot start {launcher}: {exc}') from exc
        try:
            held = _hold_init(info_read, launch.pid)
            if held is not None:
                pid, launch.init_pidfd = held
                if (
                    hold is not None
                    and _init_runs(hold)
                    and _hand_off(
                        pid, launch.init_pidfd, handoffs, token=launch_token, profile=profile, resources=resources
                    )
                ):
                    with contextlib.suppress(BrokenPipeError):  # the init was killed meanwhile
                        hold.send(b'x')
        except BaseException:
            launch.discard()
            raise
        return launch


def _hand_off(
    pid: int,
    pidfd: int,
    handoffs: collections.abc.Sequence[_Pending],
    *,
    token: bytes,
    profile: SandboxProfile,
    resources: contextlib.ExitStack,
) -> bool:
    """Call each socket hatch's handler with its listener for this launch, in the order of the hatches.

    A TCP socket hatch's port is opened first, in the guest's network namespace.
    Each handoff goes on ``resources``, so closing that ends it.

    Returns:
        False if the init has exited, as one killed from outside while it waits
        does; True once every handler has returned.

    Raises:
        IsolationError: If postern-listen fails.
        Exception: Whatever a handler raises, unchanged: a `handlers.to_service`
            one raises ``ConnectionError`` for a service it cannot reach.
    """
    ports = [each.guest_port for each in handoffs if each.guest_port is not None]
    opened: collections.deque[socket.socket] = collections.deque()
    if ports:
        listeners = _open_ports(pid, pidfd, ports, profile=profile)
        if listeners is None:
            return False
        opened.extend(listeners)
    try:
        for each in handoffs:
            # The handoff's from here, whatever its handler does.
            if each.listener is not None:
                listener, each.listener = each.listener, None
            else:
                listener = opened.popleft()
            resources.enter_context(
                handlers.handing(each.handler, listener, token, name=each.name, guest_port=each.guest_port)
            )
    finally:
        for listener in opened:
            listener.close()
    return True


def _open_ports(
    pid: int, pidfd: int, ports: collections.abc.Sequence[int], *, profile: SandboxProfile
) -> list[socket.socket] | None:
    """Run postern-listen to open ``ports`` in the network namespace of the guest ``pid``, and take its listeners.

    Through postern-launch, so at bwrap's uid: ``/proc/<pid>/ns`` is ptrace-gated,
    and only that uid owns the guest without ``CAP_SYS_PTRACE``.

    Returns:
        The listeners, in ``ports`` order, or None if the guest's init has exited.

    Raises:
        IsolationError: If postern-listen is missing, fails, or sends back other than one listener per port.
    """
    listen = _listen_path()
    launcher = _launcher_path()
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with ours:
        with theirs:
            argv = [
                launcher,
                '--close-from',
                str(_process.FIRST_INHERITED + 2),
                *bwrap_credentials(profile, os.geteuid()),
                '--',
                listen,
                '--pid',
                str(pid),
                '--pidfd',
                str(_process.FIRST_INHERITED),
                '--send',
                str(_process.FIRST_INHERITED + 1),
                *(arg for port in ports for arg in ('--port', str(port))),
            ]
            try:
                launch = _process.spawn(launcher, argv, env=bwrap_env(), inherit=(pidfd, theirs.fileno()))
            except OSError as exc:
                raise IsolationError(f'cannot start {listen}: {exc}') from exc
        with _process.Process(launch, resources=contextlib.ExitStack()) as process:
            result = process.communicate(_LISTEN_TIMEOUT_S)
        if result.returncode == _LISTEN_GUEST_GONE:
            return None
        if not result.ok:
            raise IsolationError(f'{listen} failed: {result.stderr.strip() or result.returncode}')
        return _receive_listeners(ours, len(ports))


def _receive_listeners(channel: socket.socket, count: int) -> list[socket.socket]:
    """The ``count`` listeners postern-listen sent on ``channel``, which it has finished writing to.

    Raises:
        IsolationError: If it sent other than ``count``.
    """
    channel.setblocking(False)
    try:
        _, fds, cut = _process.recv_fds(channel, 1, count)
    except BlockingIOError:
        fds, cut = [], False
    listeners: list[socket.socket] = []
    try:
        for fd in fds:
            listeners.append(socket.socket(fileno=fd))
    except BaseException:
        for fd in fds[len(listeners) :]:
            os.close(fd)
        for listener in listeners:
            listener.close()
        raise
    if len(listeners) != count or cut:
        for listener in listeners:
            listener.close()
        raise IsolationError(f'postern-listen sent {len(listeners)} listeners for {count} ports')
    return listeners


def _require_spawn_without_fork() -> None:
    """Raise unless ``posix_spawn`` here never forks, so runs no ``pthread_atfork`` handler.

    glibc's clones with ``CLONE_VM|CLONE_VFORK`` from 2.24; before that it forks
    whenever it has file actions, which every launch does. musl's never forks.

    Raises:
        IsolationError: On glibc older than 2.24.
    """
    try:
        version = os.confstr('CS_GNU_LIBC_VERSION')
    except (ValueError, OSError):
        return  # not glibc
    # Vendors append to the number: 'glibc 2.20-2014.11'.
    match = re.match(r'glibc (\d+)\.(\d+)', version or '')
    if match is not None and (int(match[1]), int(match[2])) < (2, 24):
        raise IsolationError(f'{version} forks inside posix_spawn; postern needs glibc 2.24 or later')


def _mount_table(mountinfo: str) -> list[tuple[str, str]]:
    """Each mount in the text of a ``/proc/<pid>/mountinfo``, as ``(mount point, filesystem type)``.

    Raises:
        ValueError: On a line that is not a mountinfo entry, or on a text with no
            entry: a process that can read the file has at least its ``/proc``
            mounted, so an empty one is not the mount table.
    """
    if not mountinfo:
        raise ValueError('the mount table is empty')
    mounts: list[tuple[str, str]] = []
    # Not splitlines(): the kernel ends an entry with \n alone, and leaves \r, \v, \f and U+2028 in a path as they are.
    for line in mountinfo.removesuffix('\n').split('\n'):
        fields = line.split(' ')
        try:
            # The type follows the lone '-' that ends the variable-length optional fields.
            point, fstype = fields[4], fields[fields.index('-', 6) + 1]
        except (ValueError, IndexError) as exc:
            raise ValueError(f'malformed mountinfo line {line!r}') from exc
        # The kernel writes space, tab, newline and backslash as \ooo.
        mounts.append((re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), point), fstype))
    return mounts


def _cgroupfs_bound_with(source: str, mounts: collections.abc.Iterable[tuple[str, str]]) -> str | None:
    """The mount point of a cgroupfs that a recursive bind of ``source`` could carry, or None.

    Matched on mount points alone: one that is ``source``, is above it, or is
    beneath it. A mount hidden under a later one still matches, which refuses a
    bind that would have been harmless and never passes one that is not.

    Args:
        source: The bind's source, absolute and with its symlinks resolved, as the
            mount table names paths.
        mounts: The mount table, as :func:`_mount_table` returns it.
    """
    path = pathlib.PurePosixPath(source)
    for point, fstype in mounts:
        if fstype in _CGROUP_FSTYPES and (
            path.is_relative_to(point) or pathlib.PurePosixPath(point).is_relative_to(path)
        ):
            return point
    return None


def _check_host_ids(profile: SandboxProfile) -> None:
    """Raise unless ``profile``'s uid drop names a non-root uid and a valid gid, whatever the controller's euid.

    Raises:
        ValueError: If ``host_uid`` is set and not in 1 to 4294967294, or the gid it
            pairs with (``host_gid``, else ``guest_gid``) not in 0 to 4294967294;
            ``-1`` (4294967295) means "unchanged" to ``setresuid``.
    """
    if profile.host_uid is None:
        return
    if not 1 <= profile.host_uid <= _MAX_ID:
        raise ValueError(f'SandboxProfile.host_uid must be a non-root uid, 1 to {_MAX_ID}, got {profile.host_uid!r}')
    gid = profile.host_gid if profile.host_gid is not None else profile.guest_gid
    if gid is not None and not 0 <= gid <= _MAX_ID:
        raise ValueError(f'the gid host_uid drops to must be 0 to {_MAX_ID}, got {gid!r}')


def _launcher_path() -> str:
    """The packaged ``postern-launch``.

    Never a configurable path: it runs on the host as the controller, root
    included, so a path a deployer named would hand that to whoever could replace
    the file.

    Raises:
        IsolationError: If this install carries none.
    """
    if not _PACKAGED_LAUNCH.is_file():
        raise IsolationError(
            f'this postern install carries no bwrap launcher ({_PACKAGED_LAUNCH} is missing), as an editable '
            'install or non-Linux one does not: build one with `python -m postern.build_init --in-place`'
        )
    return str(_PACKAGED_LAUNCH)


def _verify_listen(timeout: float) -> None:
    """Raise unless the packaged postern-listen runs here and was built from this postern.

    Raises:
        IsolationError: If it is missing, fails, or reports another version.
    """
    import postern  # noqa: PLC0415 — the package imports this module

    listen = _listen_path()
    try:
        launch = _process.spawn(listen, [listen, '--version'], env=bwrap_env())
    except OSError as exc:
        raise IsolationError(f'cannot start {listen}: {exc}') from exc
    with _process.Process(launch, resources=contextlib.ExitStack()) as process:
        answer = process.communicate(timeout)
    if not answer.ok:
        raise IsolationError(f'port opener {listen} failed: {answer.stderr.strip() or answer.returncode}')
    if answer.stdout.strip() != postern.__version__:
        raise IsolationError(
            f'port opener {listen} was built from postern {answer.stdout.strip()}, not {postern.__version__}; '
            'rebuild it with `python -m postern.build_init --in-place`'
        )


def _listen_path() -> str:
    """The packaged ``postern-listen``; never configurable, for the launcher's reason.

    Raises:
        IsolationError: If this install carries none.
    """
    if not _PACKAGED_LISTEN.is_file():
        raise IsolationError(
            f'this postern install carries no port opener ({_PACKAGED_LISTEN} is missing), as an editable '
            'install or non-Linux one does not: build one with `python -m postern.build_init --in-place`'
        )
    return str(_PACKAGED_LISTEN)


def _discard_process(process: _process.Process) -> None:
    process.kill()
    process.close()


def _discard_started(future: asyncio.Future[_process.Process]) -> None:
    """Stop and close a run whose start finished after the task awaiting it was cancelled."""
    if future.cancelled() or future.exception() is not None:
        return  # a start that failed has already released what it started
    process = future.result()
    process.kill()
    # On a thread of its own rather than the loop's executor: a loop shutting down
    # refuses new work, which would leave the hatches serving.
    threading.Thread(target=process.close, name='postern-discard').start()


class Sandbox:
    """A hardened bubblewrap sandbox, and the hatches that are its only channels out.

    ``hatch`` takes one hatch or a sequence of them, of any kind, and defaults to
    none (no channel is opened). A hatch is configuration: every launch serves it
    afresh, from before the guest's command starts until the launch's
    :class:`~postern.Process` is closed, and two launches share nothing of it.

    * A :class:`LaunchHatch` (`postern.grpc.GrpcHatch`) serves the launch itself on
      a Unix socket. At most one may be *unnamed*, since that one owns a fixed
      guest socket path and environment variable.
    * A :class:`ListenerHatch` (`postern.unix.UnixSocketHatch`) is a named Unix
      socket whose listener is handed to the hatch's handler.
    * A `postern.tcp.TcpSocketHatch` is a TCP port on the guest's loopback, opened
      from the host, whose listener is handed to the hatch's handler. At most 64,
      with distinct ports.

    A Unix socket is bound in a directory made for the launch, which is the
    controller's: the socket is mode 0600 and owned by the guest's host uid. A
    handler (:mod:`postern.handlers`) is called once bwrap has set the sandbox up
    and before the guest's command starts, in the order of the hatches, on the
    thread postern runs the launch on. A launch that bwrap cannot set up calls
    none.
    """

    def __init__(
        self,
        profile: SandboxProfile | None = None,
        *,
        hatch: _AnyHatch | collections.abc.Sequence[_AnyHatch] | None = None,
    ) -> None:
        self._profile = profile or SandboxProfile()
        if hatch is None:
            given: collections.abc.Sequence[object] = []
        elif isinstance(hatch, collections.abc.Sequence) and not isinstance(hatch, (str, bytes)):
            given = hatch
        else:
            given = [hatch]
        self._hatches = [_checked_hatch(each) for each in given]
        self._check_hatches()
        _check_host_ids(self._profile)
        bwrap_credentials(self._profile, os.geteuid())  # for its raise: every launch would raise the same
        if self._profile.workspace is not None:
            self._workspace = pathlib.Path(self._profile.workspace)
            self._own_workspace = False
            self._workspace.mkdir(parents=True, exist_ok=True)
        else:
            self._workspace = pathlib.Path(tempfile.mkdtemp(prefix='postern-ws-'))
            self._own_workspace = True

    def _check_hatches(self) -> None:
        """Reject a hatch set whose guest sockets, env vars or ports collide.

        Checked on the *derived* artefacts rather than the names, because distinct
        names still collide once derived, and each collision is a silent capability
        swap: a ``GrpcHatch`` and ``UnixSocketHatch('hatch', ...)`` both land on
        ``/run/postern/hatch.sock`` where the later bind shadows the earlier, and
        ``.upper()`` collides ``repo`` and ``REPO`` on ``POSTERN_HATCH_REPO``. The
        unnamed hatch is capped at one for the same reason. No two hatches share a
        host path: each socket is named for its guest socket, in the launch's own
        directory.

        Raises:
            ValueError: On a second unnamed hatch, any derived collision, a guest
                port named twice, or more TCP socket hatches than postern-listen
                opens.
        """
        bound = [each for each in self._hatches if not isinstance(each, tcp.TcpSocketHatch)]
        if sum(_guest_name(h) is None for h in bound) > 1:
            raise ValueError('a sandbox takes at most one unnamed hatch (e.g. GrpcHatch); name the rest')
        for label, derive in (
            ('guest socket paths', lambda h: _hatch_paths(h)[0]),
            ('guest environment variables', lambda h: _hatch_paths(h)[1]),
        ):
            self._reject_duplicates(bound, label, derive)
        ports = [each.guest_port for each in self._hatches if isinstance(each, tcp.TcpSocketHatch)]
        if len(ports) > _MAX_PORTS:
            raise ValueError(f'at most {_MAX_PORTS} TCP socket hatches, got {len(ports)}')
        twice = sorted({port for port in ports if ports.count(port) > 1})
        if twice:
            raise ValueError(f'TCP socket hatches name guest ports more than once: {twice}')

    @staticmethod
    def _reject_duplicates(
        hatches: collections.abc.Sequence[_BoundHatch],
        label: str,
        derive: collections.abc.Callable[[_BoundHatch], str],
    ) -> None:
        """Raise if two of ``hatches`` derive the same value."""
        seen: dict[str, list[str]] = {}
        for hatch in hatches:
            name = _guest_name(hatch)
            seen.setdefault(derive(hatch), []).append('<unnamed>' if name is None else name)
        clashes = {value: names for value, names in seen.items() if len(names) > 1}
        if clashes:
            detail = '; '.join(f'{value!r} <- {sorted(names)}' for value, names in sorted(clashes.items()))
            raise ValueError(f'hatches must not share {label}: {detail}')

    def _serve_hatches(
        self, resources: contextlib.ExitStack, launch_token: bytes
    ) -> tuple[list[tuple[_BoundHatch, str]], list[_Pending]]:
        """Bind every hatch's Unix socket for one launch, and start those that serve themselves.

        Each socket is bound in a directory made for the launch, mode 0700 and the
        controller's. It is then made mode 0600 and owned by the guest's host uid,
        the one uid that must connect to it. Only once every socket is restricted
        is the directory opened to traversal, and only when bwrap runs at another
        uid than the controller and so has to traverse it; the sockets are not
        listed to it, and their modes guard them.

        Args:
            resources: Takes each serving context, each listener and the
                directory's removal, so closing it stops the hatches and then
                removes the directory.
            launch_token: Given to each hatch that serves the launch itself.

        Returns:
            Each hatch that has a Unix socket with that socket's path on the host,
            and the handoffs to make once bwrap has set the sandbox up, both in the
            order of the hatches.

        Raises:
            IsolationError: If the profile's ``host_uid`` is set and the controller
                is not root, as when it was set after the sandbox was built.
            OSError: If a socket's path in the launch's directory would not fit in
                a ``sockaddr_un``, as under a deep ``TMPDIR``.
        """
        # For its raise, before a socket is made over to a uid this controller cannot run bwrap at.
        bwrap_credentials(self._profile, os.geteuid())
        drop_to = self._profile.host_uid
        directory: str | None = None
        sockets: list[tuple[_BoundHatch, str]] = []
        handoffs: list[_Pending] = []
        resources.callback(_close_unhanded, handoffs)
        for hatch in self._hatches:
            if isinstance(hatch, tcp.TcpSocketHatch):
                handoffs.append(_Pending(hatch.handler, guest_port=hatch.guest_port))
                continue
            if directory is None:
                directory = tempfile.mkdtemp(prefix='postern-')  # mode 0700
                resources.callback(shutil.rmtree, directory, ignore_errors=True)
            path = os.path.join(directory, os.path.basename(_hatch_paths(hatch)[0]))
            if len(os.fsencode(path)) >= _SUN_PATH_MAX:
                raise OSError(
                    errno.ENAMETOOLONG,
                    f'a hatch socket path must fit in {_SUN_PATH_MAX} bytes; '
                    f'point TMPDIR at a shorter directory than {os.path.dirname(directory)}',
                    path,
                )
            per_launch = _per_launch(hatch)
            if per_launch is not None:
                resources.enter_context(per_launch.serving(path, launch_token))
            else:
                handed = typing.cast('ListenerHatch', hatch)
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                handoffs.append(_Pending(handed.handler, name=handed.guest_name, listener=listener))
                listener.bind(path)
                listener.listen(handed.backlog)
            os.chmod(path, 0o600)
            if drop_to is not None:
                os.chown(path, drop_to, -1)
            sockets.append((hatch, path))
        if directory is not None and drop_to is not None:
            os.chmod(directory, 0o711)  # noqa: S103 — traversal only, for a bwrap at host_uid
        return sockets, handoffs

    @staticmethod
    def _hatch_wiring(
        sockets: collections.abc.Sequence[tuple[_BoundHatch, str]],
    ) -> tuple[list[str], dict[str, str]]:
        """The bwrap binds and guest env for every hatch that has a Unix socket.

        Args:
            sockets: Each such hatch with its socket on the host, as :meth:`_serve_hatches` returns them.
        """
        binds: list[str] = []
        env: dict[str, str] = {}
        for hatch, socket_path in sockets:
            guest_path, env_var = _hatch_paths(hatch)
            # Read-only: connect() writes nothing to the mount, and a guest whose kernel uid
            # owns the socket could otherwise chmod or chown it.
            binds += ['--ro-bind', socket_path, guest_path]
            env[env_var] = guest_path
        if any(_wants_connector(hatch) for hatch, _ in sockets):
            binds += ['--ro-bind', _CONNECT_SRC, GUEST_CONNECT]
            env['POSTERN_CONNECT'] = GUEST_CONNECT
        return binds, env

    @property
    def workspace(self) -> pathlib.Path:
        """The host directory bound read-write at ``/workspace`` (the guest cwd)."""
        return self._workspace

    def accessor(self) -> _workspace.Workspace:
        """A reference-closed :class:`~postern.Workspace` over the workspace.

        Read, pack or restore the guest's workspace through this rather than
        `os`/`tarfile`/`shutil`: every access is confined beneath the workspace, so
        a guest-planted symlink, ``..`` or special file is never followed out of the
        tree. The accessor only needs the directory path, so it outlives the
        Sandbox. Use it as a context manager, or call ``close()``, to release its
        anchor fd.
        """
        return _workspace.Workspace(self._workspace)

    def _start(
        self,
        argv: list[str],
        *,
        resources: contextlib.ExitStack,
        setenv: dict[str, str] | None = None,
        extra_binds: list[str] | None = None,
        handoffs: collections.abc.Sequence[_Pending] = (),
        launch_token: bytes,
    ) -> _process.Process:
        """Launch ``argv`` under bwrap and hand back the running :class:`Process`.

        ``resources`` (the hatches' serving contexts and handoffs) passes to the
        Process, which closes it when the run is closed. The launch runs whole on
        a thread of its own, through to the Process that owns it, so an interrupt
        cannot leave a guest between the two; that thread is the one each of
        ``handoffs`` is made on. ``resources`` is that thread's from here: a
        launch that fails closes it there, and an interrupt of the caller's wait
        leaves it to the launch, whose Process is discarded when it arrives.
        """

        def launch() -> _process.Process:
            try:
                return self._launch(
                    argv,
                    setenv=setenv,
                    extra_binds=extra_binds,
                    handoffs=handoffs,
                    launch_token=launch_token,
                    resources=resources,
                )
            except BaseException:
                resources.close()
                raise

        job = _Job(launch, _discard_process)
        thread = threading.Thread(target=job.run, name='postern-start', daemon=True)
        try:
            thread.start()
        except RuntimeError:
            resources.close()  # no thread was started, so no launch will
            raise
        except BaseException:
            job.abandon()  # started, and interrupted before it said so
            raise
        return job.result()

    def _launch(
        self,
        argv: list[str],
        *,
        setenv: dict[str, str] | None,
        extra_binds: list[str] | None,
        handoffs: collections.abc.Sequence[_Pending],
        launch_token: bytes,
        resources: contextlib.ExitStack,
    ) -> _process.Process:
        if not available():
            raise RuntimeError('bubblewrap (bwrap) not found on PATH; postern requires Linux + bubblewrap')
        self._refuse_writable_cgroupfs()
        # A non-root guest cannot write a host-owned workspace dir. 1777 rather than
        # 0777 (matching the tmpfs branch): without the sticky bit the guest could
        # unlink a host-written file and recreate it as an escaping symlink. It can
        # still plant one among files it owns, which is what :meth:`accessor` is for.
        if self._profile.guest_uid not in (None, 0):
            with contextlib.suppress(OSError):
                self._workspace.chmod(0o1777)
        seccomp = _seccomp.load_filter() if self._profile.seccomp else None
        launch: _process.Launch | None = None
        try:
            profile = dataclasses.replace(self._profile, workspace=self._workspace)
            cmd = build_base_argv(profile, None if seccomp is None else _SECCOMP_SLOT)
            for key, val in (setenv or {}).items():
                cmd += ['--setenv', key, val]
            cmd += extra_binds or []
            launch = _spawn(
                cmd,
                argv,
                seccomp_fd=None if seccomp is None else seccomp.fileno(),
                profile=self._profile,
                handoffs=handoffs,
                launch_token=launch_token,
                resources=resources,
            )
            if seccomp is not None:
                seccomp.close()
            return _process.Process(launch, resources=resources)
        except BaseException:
            if launch is not None:
                launch.discard()
            if seccomp is not None:
                seccomp.close()
            raise

    def _refuse_writable_cgroupfs(self) -> None:
        """Raise if the workspace, the guest's one writable bind, would bind a cgroupfs in.

        A cgroup namespace confines only where a process may be migrated. Every
        other cgroupfs write is gated by file ownership alone, which a guest whose
        kernel uid is root has over a root-owned hierarchy.

        Raises:
            IsolationError: For such a workspace, or if the mount table cannot be
                read or the workspace cannot be resolved.
        """
        try:
            mounts = _mount_table(pathlib.Path(_MOUNTINFO).read_text(encoding='utf-8', errors='surrogateescape'))
        except (OSError, ValueError) as exc:
            raise IsolationError(f'cannot read {_MOUNTINFO} to check the workspace: {exc}') from exc
        workspace = os.fspath(self._workspace)
        try:
            # strict: without it realpath returns what it could not resolve as written.
            resolved = os.path.realpath(workspace, strict=True)
        except OSError as exc:
            raise IsolationError(f'cannot resolve the workspace {workspace!r} to check it') from exc
        point = _cgroupfs_bound_with(resolved, mounts)
        if point is not None:
            raise IsolationError(
                f'the workspace {workspace!r} would bind the cgroupfs at {point!r} into the guest writable; '
                'it must not be on a cgroupfs or have one mounted beneath it'
            )

    def _init_path(self) -> str:
        """The packaged guest init, bound in read-only as PID 1 of every run.

        Never a configurable path: what the init takes in its argv and does with
        ``--hold`` is postern's own contract with it, which changes with postern.

        Raises:
            IsolationError: If this install carries none.
        """
        if not _PACKAGED_INIT.is_file():
            raise IsolationError(
                f'this postern install carries no guest init ({_PACKAGED_INIT} is missing), as an editable install or '
                'non-Linux one does not: build one with `python -m postern.build_init --in-place`'
            )
        return str(_PACKAGED_INIT)

    def _supervised(self, work_argv: list[str], *, code: str | None = None, launch_token: bytes) -> _process.Process:
        """Start ``work_argv`` under the guest's init, with every hatch bound and served.

        The one funnel behind :meth:`run`, :meth:`run_bash` and :meth:`run_python`.
        The init is bwrap's ``--as-pid-1`` entrypoint. It applies the resource
        backstops, forks, and the child execs ``work_argv``.

        Args:
            work_argv: What the init's forked child execs.
            code: ``POSTERN_CODE`` when ``work_argv`` runs the shim
                (:meth:`run_python`); ``None`` for an arbitrary program, which reads
                its own input.
            launch_token: What each socket hatch's handler receives with this launch's
                listener (`handlers.Handoff.token`), and what each hatch that
                serves the launch itself is served with.

        Returns:
            The running process, which owns the hatches' serving contexts.

        Raises:
            IsolationError: If there is no guest init to launch.
            OSError: If a hatch's socket path would not fit in a ``sockaddr_un``,
                as under a deep ``TMPDIR``.
            TypeError: If ``launch_token`` is not bytes.
            ValueError: If ``launch_token`` is longer than `handlers.MAX_TOKEN`.
        """
        handlers.check_token(launch_token)
        # Under --clearenv, guest code reading os.environ['POSTERN_HATCH'] would
        # raise KeyError with no hatch configured; seed it empty instead.
        env = {'POSTERN_HATCH': ''}
        as_bytes = str(self._profile.rlimit_as or 0)
        binds = ['--ro-bind', self._init_path(), _GUEST_INIT]
        if code is not None:
            # The shim applies RLIMIT_AS once its interpreter is up, so the init must not.
            binds += ['--ro-bind', _SHIM_SRC, _GUEST_SHIM]
            env = {'POSTERN_CODE': code, 'POSTERN_AS': as_bytes, **env}
            as_bytes = '0'
        limits = ['--nproc', str(self._profile.rlimit_nproc), '--as', as_bytes]
        entrypoint = [_GUEST_INIT, *limits, '--', *work_argv]
        stack = contextlib.ExitStack()
        try:
            sockets, handoffs = self._serve_hatches(stack, launch_token)
            hatch_binds, hatch_env = self._hatch_wiring(sockets)
        except BaseException:
            stack.close()
            raise
        return self._start(
            entrypoint,
            resources=stack,
            setenv={**env, **hatch_env},
            extra_binds=hatch_binds + binds,
            handoffs=handoffs,
            launch_token=launch_token,
        )

    def run(
        self, argv: list[str], *, timeout: float = 60, max_output: int | None = None, launch_token: bytes = b''
    ) -> _process.ProcResult:
        """Run ``argv`` inside the sandbox and return its result.

        The entrypoint for a program that is not Python. It runs under the same
        guest init as :meth:`run_python`, so ``argv`` inherits ``RLIMIT_NPROC`` and
        ``RLIMIT_AS`` across the exec, has its orphaned descendants reaped, and is
        not PID 1 itself. It needs no interpreter in the sandbox.

        Every configured hatch is served for the launch. A gRPC or Unix socket
        hatch is a socket file in the guest, at ``$POSTERN_HATCH`` or
        ``$POSTERN_HATCH_<NAME>``, and a TCP socket hatch a port on the guest's
        loopback, so ``argv`` reaches each with no in-guest relay.

        ``launch_token``, at most `handlers.MAX_TOKEN` bytes, is a name the caller
        chose for the launch. Each socket hatch's handler receives it with this
        launch's listener, as `handlers.Handoff.token`, so whatever serves several
        launches can tell them apart. A `postern.grpc.GrpcHatch` calls each
        servicer factory with it, to make this launch's servicer. A sandbox with
        no hatch takes a token and sends it nowhere.
        """
        return self.start(argv, launch_token=launch_token).communicate(timeout, max_output=max_output)

    def run_bash(
        self,
        script: str,
        *,
        shell: str = 'bash',
        timeout: float = 60,
        max_output: int | None = None,
        launch_token: bytes = b'',
    ) -> _process.ProcResult:
        """Run ``script`` inside the sandbox as ``shell -c script``.

        Args:
            script: The script text. It is an argument to ``shell`` in the guest,
                never interpolated into a host command line.
            shell: The shell to run it with. Must exist in the sandbox, which a
                curated ``rootfs`` need not provide.
            timeout: Seconds before the launch is killed.
            max_output: Maximum total bytes of stdout and stderr to buffer. Output
                beyond this is discarded and result.truncated is set.
            launch_token: The name the caller chose for the launch, as :meth:`run`
                describes.

        Returns:
            The launch's result.
        """
        return self.start_bash(script, shell=shell, launch_token=launch_token).communicate(
            timeout, max_output=max_output
        )

    def run_python(
        self, code: str, *, timeout: float = 60, max_output: int | None = None, launch_token: bytes = b''
    ) -> _process.ProcResult:
        """Run untrusted Python ``code`` inside the sandbox.

        The init's child execs ``profile.python`` on the shim to run ``code``, and
        the shim applies ``RLIMIT_AS`` once that interpreter is up.

        Each gRPC or Unix socket hatch binds its own socket in: the unnamed hatch
        exports its path as ``POSTERN_HATCH``, a named one as
        ``POSTERN_HATCH_<NAME>``. A TCP socket hatch is a port on the guest's
        loopback. The client library that dials one comes from the guest's bound
        environment.
        """
        return self.start_python(code, launch_token=launch_token).communicate(timeout, max_output=max_output)

    def start(self, argv: list[str], *, launch_token: bytes = b'') -> _process.Process:
        """Start ``argv`` in the sandbox, as :meth:`run` does, and return at once.

        The :class:`Process` streams the output as it arrives
        (:meth:`Process.output`) and can be stopped (:meth:`Process.terminate`).
        Use it as a context manager: the run's hatches serve until it is closed.
        """
        return self._supervised(list(argv), launch_token=launch_token)

    def start_bash(self, script: str, *, shell: str = 'bash', launch_token: bytes = b'') -> _process.Process:
        """Start ``shell -c script`` in the sandbox, as :meth:`run_bash` does, and return at once."""
        return self._supervised([shell, '-c', script], launch_token=launch_token)

    def start_python(self, code: str, *, launch_token: bytes = b'') -> _process.Process:
        """Start ``code`` in the sandbox, as :meth:`run_python` does, and return at once."""
        return self._supervised([self._profile.python, '-u', _GUEST_SHIM], code=code, launch_token=launch_token)

    async def _astart(
        self,
        starter: collections.abc.Callable[..., _process.Process],
        *args: object,
        **kwargs: object,
    ) -> _process.AsyncProcess:
        loop = asyncio.get_running_loop()
        future = loop.run_in_executor(None, functools.partial(starter, *args, **kwargs))
        try:
            process = await asyncio.shield(future)
        except asyncio.CancelledError:
            future.add_done_callback(_discard_started)
            raise
        try:
            return _process.AsyncProcess(process)
        except BaseException:
            process.kill()
            process.close()
            raise

    async def astart(self, argv: list[str], *, launch_token: bytes = b'') -> _process.AsyncProcess:
        """Start ``argv`` as :meth:`start` does, for asyncio. Use with ``async with``."""
        return await self._astart(self.start, argv, launch_token=launch_token)

    async def astart_bash(
        self, script: str, *, shell: str = 'bash', launch_token: bytes = b''
    ) -> _process.AsyncProcess:
        """Start ``shell -c script`` as :meth:`start_bash` does, for asyncio."""
        return await self._astart(self.start_bash, script, shell=shell, launch_token=launch_token)

    async def astart_python(self, code: str, *, launch_token: bytes = b'') -> _process.AsyncProcess:
        """Start ``code`` as :meth:`start_python` does, for asyncio."""
        return await self._astart(self.start_python, code, launch_token=launch_token)

    def verify(self, *, timeout: float = 30) -> None:
        """Fail fast at startup unless the sandbox actually launches here.

        Every control is already fail-closed on the launch path: the strict
        ``--unshare-*`` flags make bwrap abort if it cannot create the namespaces,
        apply ``--uid`` or drop capabilities, and :func:`_seccomp.load_filter`
        refuses an architecture the filter does not cover. A successful launch is
        therefore the proof, and this triggers one trivial launch so a broken
        platform — no user namespace, gVisor, an uncovered arch — surfaces at
        startup rather than on the first real request.

        The trivial launch is the init's own ``--version``, run inside the sandbox,
        and its answer must be this postern's version, as must the launcher's. With
        a TCP socket hatch, the port opener's must too. The trivial launch serves
        the hatches like any other, with an empty token: each socket hatch's
        handler is called with a handoff that ends at once, so the control
        socket a `handlers.to_service` one names must be listening, and a
        `postern.grpc.GrpcHatch`'s servicer factories are called.

        Raises:
            IsolationError: If ``seccomp`` is disabled in the profile, there is no
                guest init or launcher, the trivial launch fails, or the init, the
                launcher or the port opener was built from another postern version.
            Exception: Whatever a handler raises, unchanged: ``ConnectionError``
                from a `handlers.to_service` one whose service cannot be reached.
            ChildProcessError: If something else in this process reaped a
                launch's child.
        """
        if not self._profile.seccomp:
            raise IsolationError('seccomp is disabled; refusing to treat this as a hardened sandbox')
        import postern  # noqa: PLC0415 — the package imports this module

        # The launcher is postern's own, and runs on the host as every launch runs it.
        _require_init_control()
        _require_spawn_without_fork()
        launcher = _launcher_path()
        try:
            launch = _process.spawn(launcher, [launcher, '--version'], env=bwrap_env())
        except ChildProcessError:
            raise  # the process's own child handling, not the platform's isolation
        except OSError as exc:
            raise IsolationError(f'cannot start {launcher}: {exc}') from exc
        with _process.Process(launch, resources=contextlib.ExitStack()) as process:
            answer = process.communicate(timeout)
        if not answer.ok:
            raise IsolationError(f'launcher {launcher} failed: {answer.stderr.strip() or answer.returncode}')
        reported = answer.stdout.strip()
        if reported != postern.__version__:
            raise IsolationError(
                f'launcher {launcher} was built from postern {reported}, not {postern.__version__}; '
                'rebuild it with `python -m postern.build_init --in-place`'
            )
        if any(isinstance(each, tcp.TcpSocketHatch) for each in self._hatches):
            _verify_listen(timeout)
        # The init itself, inside the sandbox, where every launch runs it and nowhere
        # else: it needs nothing from the rootfs (a rootfs need not carry Python).
        result = self.run([_GUEST_INIT, '--version'], timeout=timeout)
        if not result.ok:
            raise IsolationError(f'sandbox failed to launch: {result.stderr.strip() or result.returncode}')
        reported = result.stdout.strip()
        if reported != postern.__version__:
            raise IsolationError(
                f'guest init {self._init_path()} was built from postern {reported}, not {postern.__version__}; '
                'rebuild it with `python -m postern.build_init --in-place`'
            )

    def close(self) -> None:
        """Remove the workspace if this Sandbox created it (a no-op for a caller-owned path)."""
        if self._own_workspace:
            shutil.rmtree(self._workspace, ignore_errors=True)

    def __enter__(self) -> typing.Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
