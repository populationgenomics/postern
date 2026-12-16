"""Unix socket hatches: a named Unix socket in the guest, served by a handler on the host.

Where `postern.grpc.GrpcHatch` grants the guest a set of typed methods, a
`UnixSocketHatch` gives it **one socket** and nothing else: a raw bidirectional
byte stream. The guest reaches it as an ordinary file at
``/run/postern/<name>.sock``, exported as ``$POSTERN_HATCH_<NAME>``, so a sandbox
carries as many as it has resources, one socket per resource. Nothing runs in
the guest to serve it, so a bare ``git`` under `Sandbox.run` reaches it, not only
a `run_python` guest.

    from postern import Sandbox, SandboxProfile
    from postern.handlers import to_stdio
    from postern.unix import UnixSocketHatch, git_url

    hatch = UnixSocketHatch('repo', to_stdio(['git', 'upload-pack', '/srv/repo.git']))
    sandbox = Sandbox(SandboxProfile(), hatch=hatch)
    sandbox.run(['git', '-c', 'protocol.ext.allow=always', 'clone', git_url('repo'), 'work'])

The hatch is configuration. Every launch gets a socket of its own, and the
hatch's handler is called with that launch's listener: `postern.handlers`
describes what a handler receives, the handlers postern ships, and what one may
trust. Stdlib-only: no extra to install.

What the socket itself tells the guest: nothing useful. The host-side path is not
in the environment, and ``SO_PEERCRED`` from inside reads ``(0, 65534, 65534)``:
the controller's pid is not mapped into the guest's pid namespace and its uid is
not mapped into the guest's user namespace. The host *path* is still visible in
``/proc/self/mountinfo``, as every bwrap bind source is: an information leak
rather than a reachable path.
"""

from __future__ import annotations

import dataclasses
import typing
from collections.abc import Callable

from postern import _sandbox, handlers

# Bound as names, not reached through _sandbox: __all__ below re-exports these two.
from postern._sandbox import guest_env_var, guest_socket_path


@dataclasses.dataclass(frozen=True)
class UnixSocketHatch:
    """Serve the Unix socket ``/run/postern/<name>.sock`` in the guest with ``handler``.

    Configuration only: each launch binds the socket afresh, in a directory of
    its own on the host, and calls ``handler`` with that launch's listener.

    Attributes:
        name: The capability's name in the guest: its socket is bound at
            ``/run/postern/<name>.sock`` and exported as ``POSTERN_HATCH_<NAME>``. A
            Python identifier, because it becomes both a path component and an
            environment variable name.
        handler: Called once per launch with its `postern.handlers.Handoff`, as
            `postern.handlers` describes. `postern.handlers.to_stdio` makes one
            that runs a command per connection.
        backlog: The socket's ``listen`` backlog. A handler that serves at most
            ``max_conns`` connections at once leaves further ones here, and past
            ``max_conns + backlog`` the kernel refuses the guest's dial, rather than
            anything on the host absorbing it.

    Raises:
        TypeError: If ``name`` is not a str, ``handler`` is not callable, or
            ``backlog`` is not an int.
        ValueError: If ``name`` is not usable as a path component and an
            environment variable's tail, or ``backlog`` is negative.
    """

    name: str
    handler: Callable[[handlers.Handoff], None]
    backlog: int = dataclasses.field(default=64, kw_only=True)

    # Asks `Sandbox` to bind the in-guest stdio↔UDS connector at $POSTERN_CONNECT:
    # git's ext:: transport and its kind reach a byte stream, not a socket.
    guest_connector: typing.ClassVar[bool] = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str):
            raise TypeError(f'UnixSocketHatch.name must be a str, got {self.name!r}')
        _sandbox.validate_guest_name(self.name)
        handlers.check_handler('UnixSocketHatch', self.handler)
        if isinstance(self.backlog, bool) or not isinstance(self.backlog, int):
            raise TypeError(f'UnixSocketHatch.backlog must be an int, got {self.backlog!r}')
        if self.backlog < 0:
            raise ValueError(f'UnixSocketHatch.backlog must not be negative, got {self.backlog}')

    @property
    def guest_name(self) -> str:
        """This hatch's name in the guest, from which `Sandbox` derives its socket and environment variable."""
        return self.name

    @property
    def guest_env_var(self) -> str:
        """The environment variable naming this hatch's socket inside the sandbox."""
        return _sandbox.guest_env_var(self.name)


def git_url(
    name: str,
    *,
    profile: _sandbox.SandboxProfile | None = None,
    python: str | None = None,
) -> str:
    """The ``ext::`` URL a guest uses to reach the Unix socket hatch called ``name``.

    git has no unix-socket transport, but ``ext::`` carries its native protocol over
    an arbitrary command's stdin/stdout, so the bound-in connector reaches the hatch.
    git gates ``ext::`` behind ``protocol.ext.allow`` because such a URL is command
    execution and hostile fetched content (a submodule URL) could smuggle one in.
    Inside the sandbox that gate protects nothing, so enable it per invocation and
    leave the host's git config alone:

        git -c protocol.ext.allow=always clone <git_url('repo', profile=profile)> work

    The URL passes no ``%s``/``%S``/``%G``, so git sends no service or repository
    line: the host fixed both when it made the hatch's handler.

    Args:
        name: The hatch to reach.
        profile: The profile the guest will run under; the interpreter comes from
            ``profile.python``, so the URL cannot disagree with the sandbox it runs
            in. Omitting it falls back to a bare ``python3`` off the guest ``PATH``,
            which ``SandboxProfile.with_venv`` does not touch and a curated
            ``rootfs`` need not populate, and git reports that as
            ``cannot run python3: No such file or directory``.
        python: An explicit interpreter, overriding ``profile``.

    Raises:
        ValueError: If ``name`` is not usable as a hatch name.
    """
    _sandbox.validate_guest_name(name)
    interpreter = python or (profile.python if profile is not None else 'python3')
    return f'ext::{interpreter} {_sandbox.GUEST_CONNECT} {_sandbox.guest_socket_path(name)}'


# Re-exported for callers that build guest command lines by hand.
__all__ = [
    'UnixSocketHatch',
    'git_url',
    'guest_env_var',
    'guest_socket_path',
]
