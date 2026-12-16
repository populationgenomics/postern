"""A command per connection: the guest's connection as a command's stdin and stdout.

What `postern.handlers.to_stdio` and `postern.handlers.to_stdio_of` serve a
socket hatch's connections with. Per accepted connection a *chooser* decides what
the guest's bytes are spliced to:

    choose(stream) -> Process | None

* ``stream`` is the accepted connection (``stream.conn``), the hatch it arrived on
  (``stream.hatch``) and its launch's token (``stream.token``).
* return ``Process(argv)`` to hand the connection to a subprocess as its stdin and
  stdout, or ``None`` to refuse (the guest sees end-of-stream). The verdict
  *describes* the command and postern spawns it, which is what puts the
  connection into ordinary-stdio shape before there is a child to race;
  `Process.from_popen` is the escape hatch, and says what it costs.
* postern owns the *lifecycle* after the verdict: waiting for the command, then
  terminate-then-kill teardown and reaping the process group. It does not own the
  data path: the socket **is** the command's stdio, so the kernel moves the bytes.
  No pump, so no payload ceiling to tune and no buffering to configure.

The motivating case is **git**: its native wire protocol is pkt-line over a raw
bidirectional stream, and ``ext::`` carries that over a command's stdin/stdout, so
a byte pump reaches a Unix socket (`postern._stream_connect`, bound into the guest
as ``$POSTERN_CONNECT``, is that pump; `postern.unix.git_url` names it).

Trust model
-----------
Every byte the guest sends is attacker-controlled, and here those bytes are handed
to a host-side process. The batteries are built so guest input can only ever be a
subprocess's **stdin** — never its argv, env, cwd, or the destination of a dial,
all of which are fixed when the handler is made. One socket per resource makes
the wrong resource unrepresentable and nothing parses anything; the service is
fixed too, so a hatch bound to ``git upload-pack`` cannot be talked into
``receive-pack``. `Process` also defaults its subprocess to a scrubbed environment
and a discarded stderr, both host state the guest must not read (see
`postern.handlers.to_stdio`).

What a Unix socket hatch's socket itself tells the guest: nothing useful. It arrives at
``/run/postern/<name>.sock``, so the host-side path is not in the environment, and
``SO_PEERCRED`` from inside reads ``(0, 65534, 65534)`` — the controller's pid is
not mapped into the guest's pid namespace and its uid is not mapped into the
guest's user namespace. The host *path* is still visible in
``/proc/self/mountinfo``, as every bwrap bind source is: an information leak rather
than a reachable path.

A hostile guest can hold ``max_conns`` slots — and each slot's subprocess — for as
long as its connections live, so size the cap for the workload and rely on the
outer ``Sandbox.run(timeout=...)`` as the backstop that EOFs every connection at
once.

The kernel reports the command's disposition to the guest exactly: a command that
consumed its input and exited leaves an empty receive queue, so the guest reads
end-of-stream, while one that died mid-request leaves the remainder queued, so the
guest reads a reset. That distinction is the only failure signal a stream with no
framing of its own has.

Teardown and its caveats
------------------------
Linux is the only platform postern sandboxes *on* (bubblewrap), but a command is
host-side and this module runs anywhere. Teardown signals the command's process *group*,
because a child the command left behind inherits the guest's socket and would hold
the connection open after the command is gone. Doing that safely means observing
the command's exit **without reaping it**: an unreaped zombie is what proves the
leader's pid — and so the group id captured at spawn — is still ours rather than a
number the kernel has since handed to somebody else.

Three tiers observe the exit, in ``_WAITID``'s order, because no single interface
is portable:

1. ``os.waitid(..., WNOWAIT)``. Always present on Linux. On darwin CPython exposes
   it only from 3.13, and the floor here is 3.11, hence the ``getattr``.
2. ``kqueue``/``EVFILT_PROC``/``NOTE_EXIT`` on macOS and the BSDs. ``EVFILT_PROC``
   reports an immediate ``NOTE_EXIT`` for a pid that does not exist *at all*, so a
   registration only answers the question for a pid we own and have not reaped.
3. ``Popen.poll()``/``wait()``, a floor. These reap, so `_reap` then declines to
   signal a group it can no longer prove is ours, and a background child survives
   holding the guest's socket.

**Caveat 1 — another reaper in the controller voids the group signal.** If
anything else in the controller reaps arbitrary children — a supervisor loop
calling ``waitpid(-1)``, ``multiprocessing``, an asyncio child watcher, ``SIGCHLD``
set to ``SIG_IGN`` — teardown silently skips the process-group kill. ``Popen``
synthesises an exit status of 0 on ``ECHILD``, which is indistinguishable from a
clean exit, and signalling on that ambiguity would aim a stale group kill at
another connection's command. What leaks is the command's *children*; the
connection's thread and the slot come back.

**Caveat 2 — a grandchild that leaves the process group escapes teardown.** A
shell's ``&`` child stays in the group; a sidecar that calls ``setsid()`` leaves
it, and nothing here reaches it. ``max_conns`` still holds, so the cost is one
leaked process and one leaked descriptor per connection, unbounded across
reconnections. Read "a background child it left behind", wherever this module says
it, as "one that stays in the group".
"""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import logging
import os
import select
import selectors
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence

from postern import _log

# The public module this one is reached through.
log = logging.getLogger('postern.handlers')

_CHUNK = 65536
# How long to wait for a subprocess to die after terminate(), and for the guest to
# close after we half-close, before forcing the issue.
DEFAULT_GRACE = 5.0
# Teardown budget for a verdict rejected at construction: enough for SIGTERM to
# land before SIGKILL, since the caller has no handle to reap it later.
_REJECT_GRACE = 0.5
# A poll rather than `Popen.wait(timeout=...)` because that reaps, and the reap is
# what invalidates the group id.
_EXIT_POLL = 0.02
# How long `drain` waits for the *next* byte before calling the receive queue
# empty: a quiet-period test, not a share of `grace`, which caps the whole drain.
_DRAIN_QUIET = 0.1
# The exit-observation tiers; see "Teardown and its caveats" above. waitid through
# getattr: CPython exposes it on darwin only from 3.13, and the floor here is 3.11.
_WAITID = getattr(os, 'waitid', None)
_P_PID = getattr(os, 'P_PID', 0)
_WEXITED = getattr(os, 'WEXITED', 0)
_WNOWAIT = getattr(os, 'WNOWAIT', 0)
# The whole kqueue family through getattr: `select.kevent` and the KQ_* constants
# exist only on the BSDs, so naming one directly is an attribute error on Linux at
# *type-check* time even though the call site can never run there.
_KQUEUE = getattr(select, 'kqueue', None)
_KEVENT = getattr(select, 'kevent', None)
_KQ_FILTER_PROC = getattr(select, 'KQ_FILTER_PROC', None)
_KQ_NOTE_EXIT = getattr(select, 'KQ_NOTE_EXIT', None)
_KQ_EV_ADD = getattr(select, 'KQ_EV_ADD', 0)
_KQ_EV_ONESHOT = getattr(select, 'KQ_EV_ONESHOT', 0)
# File status flags to clear before handing the connection over as a command's
# stdio. They live on the *open file description*, which the child's fds 0 and 1
# are dup2's of, so whatever is set here is what the command runs with.
_HANDOVER_CLEAR_FL = 0
for _name in ('O_NONBLOCK', 'O_ASYNC', 'O_APPEND', 'O_DIRECT', 'O_NOATIME'):
    _HANDOVER_CLEAR_FL |= getattr(os, _name, 0)
# F_SETSIG. Not in the fcntl module on every platform, and only consulted when
# O_ASYNC is set, but zeroed with the owner so no stale signal number survives.
_F_SETSIG = getattr(fcntl, 'F_SETSIG', None)
# Linux-only, hence the getattr; harmless where absent.
_SO_PASSCRED = getattr(socket, 'SO_PASSCRED', None)
# Socket options whose value is a `struct timeval`, whose width differs by platform
# (16 bytes on Linux LP64, 12 on darwin): the length the kernel reports for the
# current value is the length written back, never a hard-coded one.
_TIMEOUT_OPTS = (socket.SO_RCVTIMEO, socket.SO_SNDTIMEO)
_TIMEVAL_MAX = 32
# Everything a host-side subprocess gets of the host's environment: it chews on
# guest bytes, so it must not inherit the controller's secrets (cf. _sandbox.bwrap_env).
_MINIMAL_PATH = '/usr/local/bin:/usr/bin:/bin'


# --------------------------------------------------------------------------- #
# Stream / Process — the chooser's data model                                  #
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class Stream:
    """One accepted guest connection handed to the chooser.

    ``conn`` is the raw socket; postern splices it according to the verdict you
    return, so a chooser normally never touches it. ``hatch`` is the Unix socket
    hatch's name, or a TCP socket hatch's port in decimal, so one chooser can serve
    several hatches and still know which capability was dialled. ``token`` is the
    launch token the caller gave the launch the connection came from.

    **The socket is handed over, not lent.** A `Process` verdict makes it the
    command's stdin and stdout, so it is normalised at handover — blocking, no
    signal-driven I/O, no socket timeouts — and a chooser's settings for those
    properties are undone (:func:`_normalise_stdio` lists what it leaves alone). In
    particular do not reach for :meth:`socket.socket.settimeout` to
    bound a preamble read: CPython implements it by setting ``O_NONBLOCK``, which
    lives on the open file description the command's fds 0 and 1 are dup2's of, so
    it truncates the command's response and the guest reads that as a clean
    end-of-stream. Use :meth:`read_preamble`, which touches no flags.

    Bound that read: a chooser that blocks for ever on a guest that connects and
    sends nothing costs a slot until its launch ends, which shuts the connection
    down under it.
    """

    conn: socket.socket
    hatch: str
    token: bytes = b''

    def read_preamble(self, max_bytes: int, timeout: float) -> bytes:
        """Read up to ``max_bytes``, waiting at most ``timeout`` seconds in total.

        Readiness comes from a selector rather than a socket timeout, so the
        connection's file status flags stay as the command will need them. Returns
        what arrived — short, or empty on timeout or immediate end-of-stream —
        rather than raising: a guest that says nothing is a refusal waiting to be
        made, not an error.
        """
        deadline = time.monotonic() + timeout
        buf = bytearray()
        with contextlib.suppress(OSError, ValueError):
            while len(buf) < max_bytes and (remaining := deadline - time.monotonic()) > 0:
                if not _readable(self.conn, remaining):
                    break
                chunk = self.conn.recv(max_bytes - len(buf))
                if not chunk:
                    break
                buf += chunk
        return bytes(buf)


@dataclasses.dataclass
class Process:
    """A chooser's verdict: run ``argv`` with the connection as its stdin and stdout.

    **Declarative on purpose.** The verdict describes the command; postern spawns
    it. The connection has to be put into ordinary-stdio shape *before* ``Popen``,
    and a verdict that arrives holding an already-spawned `Popen` is too late to
    fix. Owning the spawn also means ``start_new_session=True`` is guaranteed rather
    than remembered, so teardown always has a process group of its own to signal,
    and the pipe/stderr contract is checked in one place.

    The socket **is** the command's stdin and stdout, so the kernel moves the bytes
    and nothing in this process is on the data path. Half-close propagates natively:
    the guest's ``shutdown(SHUT_WR)`` is an EOF on the command's stdin, which is how
    ``git upload-pack`` learns the request is over, and the command's exit is the EOF
    the guest reads. postern's remaining job is lifecycle — wait for the command,
    then terminate, kill and reap its process group.

    Args:
        argv: The command, as a list (never a string through a shell).
            ``None`` is reserved for :meth:`from_popen`.
        cwd: Working directory; defaults to ``/``. See `postern.handlers.to_stdio`.
        env: Environment; defaults to a fixed minimal ``PATH``. See
            `postern.handlers.to_stdio`, which documents why the controller's own
            environment is not inherited.
        stderr: Where fd 2 goes; discarded by default. ``PIPE`` and ``STDOUT``
            are both refused — see `postern.handlers.to_stdio`.
    """

    argv: Sequence[str] | None = None
    cwd: str | os.PathLike[str] | None = None
    env: Mapping[str, str] | None = None
    stderr: int | None = subprocess.DEVNULL

    # Set when this verdict is attached to a connection, or up front by
    # from_popen. Read-only: a writable field reaches the adopted path with none of
    # :meth:`from_popen`'s validation. ``None`` until it is attached.
    _proc: subprocess.Popen[bytes] | None = dataclasses.field(default=None, init=False, repr=False)
    # The command's process group, captured at spawn and not at teardown: by then
    # the leader may have been reaped, so ``getpgid`` on its pid is ESRCH (and on
    # darwin it is ESRCH for a zombie regardless) while the *group* is still alive
    # holding a descriptor for the guest's socket. ``None`` when the command is not
    # its own group leader — an adopted `Popen` built without
    # ``start_new_session=True``, whose group is the controller's own. Read-only: a
    # writable pgid is a ``killpg`` at an arbitrary group.
    _pgid: int | None = dataclasses.field(default=None, init=False, repr=False)
    # Whether the adopted path was *asked for*. Not the same question as "``proc``
    # is set".
    _adopted: bool = dataclasses.field(default=False, init=False, repr=False)
    # A verdict describes *one* connection's command; see _claim.
    _claimed: bool = dataclasses.field(default=False, init=False, repr=False)
    _disposed: bool = dataclasses.field(default=False, init=False, repr=False)
    _lock: threading.Lock = dataclasses.field(default_factory=threading.Lock, init=False, repr=False)

    @property
    def proc(self) -> subprocess.Popen[bytes] | None:
        """The command, once it has been spawned or adopted. Read-only."""
        return self._proc

    @property
    def pgid(self) -> int | None:
        """The command's process group, captured at spawn. Read-only."""
        return self._pgid

    def __post_init__(self) -> None:
        # Ahead of the argv check, so a Process() with no argv is still checked.
        # An adopted Popen's real fd 2 is not visible here — _attach checks that.
        check_stderr(self.stderr)
        if self.argv is None:
            return  # from_popen, or a Process() refused at attach
        self.argv = list(self.argv)
        if not self.argv:
            raise ValueError('Process(argv) requires a command')

    @classmethod
    def from_popen(cls, proc: subprocess.Popen[bytes]) -> Process:
        """Adopt a `Popen` you spawned yourself: you own the descriptor hygiene.

        The escape hatch for what ``argv``/``cwd``/``env``/``stderr`` do not cover,
        ``pass_fds`` for one. The child is already running by the time postern
        sees this verdict, so the connection cannot be normalised without racing it;
        postern *validates* instead and refuses a connection that is not in
        ordinary-stdio shape, naming the reason. That is loud rather than silently
        corrupt, but it is late — the child may already have died on ``EAGAIN``. Put
        the socket in ordinary shape, or never touch it, before you spawn.

        Spawn with ``stdin=stream.conn.fileno(), stdout=stream.conn.fileno()`` and
        ``start_new_session=True``; without the latter ``pgid`` is ``None`` and
        teardown can only signal the command itself, so a background child it leaves
        behind keeps the guest's connection open.

        Some arguments make ``subprocess`` fork the controller, where it otherwise
        uses ``vfork`` on Linux. ``preexec_fn`` forks and runs Python in the child:
        a copy of this one thread, in which whatever lock another thread held stays
        held. Do not pass it. ``user=``, ``group=`` and ``extra_groups=`` fork too,
        which runs every ``pthread_atfork`` handler a library registered. For an
        rlimit or another uid, put a wrapper in ``argv`` instead (``prlimit``,
        ``setpriv``).

        **This drops three defaults that are security properties.** A `Popen` you
        built has none of them unless you passed them yourself:

        * ``stderr``. The declarative path defaults to ``DEVNULL`` and *refuses*
          ``STDOUT``, because stdout is the guest's socket and a command's
          diagnostics quote host paths. ``Popen`` inherits fd 2, and
          ``stderr=subprocess.STDOUT`` merges it into the guest's stream. postern
          detects that last case where the platform allows (Linux, by comparing the
          child's fd 2 with the connection) and refuses the verdict, but pass
          ``DEVNULL`` or a file.
        * ``env``. The declarative path passes a fixed minimal ``PATH``; ``Popen``
          inherits the controller's entire environment, secrets included, into a process
          whose stdin is attacker-controlled. Pass ``env=`` explicitly.
        * ``cwd``. The declarative path uses ``/``; ``Popen`` inherits the controller's
          working directory, so the capability depends on where the controller was
          started. Pass ``cwd=`` explicitly.

        ``env`` and ``cwd`` are not policed here — owning the hygiene is this
        method's premise. The one that is checked is the one that leaks host state
        *to the guest*.
        """
        verdict = cls()
        verdict._proc = proc
        verdict._adopted = True
        verdict._capture_pgid()
        held = [name for name in ('stdin', 'stdout', 'stderr') if getattr(proc, name) is not None]
        if held:
            # Reap before raising, or a guest reconnecting in a loop grows the
            # host's process table with abandoned children.
            verdict.dispose(_REJECT_GRACE)
            raise ValueError(
                f"Process.from_popen(proc) requires the connection as the command's stdio, but {held} "
                f'{"is" if len(held) == 1 else "are"} a pipe. Nothing pumps a pipe: pass '
                'stdin=stream.conn.fileno(), stdout=stream.conn.fileno() and a file or DEVNULL for stderr.'
            )
        return verdict

    def _capture_pgid(self) -> None:
        """Record the group id while the leader is certainly still alive."""
        if self._proc is None:
            return
        with contextlib.suppress(OSError, AttributeError):
            if os.getpgid(self._proc.pid) == self._proc.pid:
                self._pgid = self._proc.pid

    def _claim(self) -> bool:
        """Take ownership of this verdict for one connection. False if taken.

        A verdict describes *one* connection's command, so `Commands.serve` claims
        one before attaching it and refuses one it cannot claim — a chooser that
        caches a verdict would otherwise splice a second connection to nothing. It
        must forget a verdict it could not claim before it
        raises: it is another connection's, and the per-connection ``finally`` would
        tear down that connection's command.
        """
        with self._lock:
            if self._claimed:
                return False
            self._claimed = True
            return True

    def _attach(self, conn: socket.socket, grace: float) -> None:
        """Make ``conn`` this verdict's command's stdio. Called only by `Commands.serve`.

        Normalise, then spawn — in that order and with nothing in between.
        """
        if self._adopted:
            merged = _stderr_is_the_connection(self._proc, conn)
            if merged:
                self.dispose(grace)
                raise ValueError(
                    "this verdict's command has the connection as its stderr as well as its stdout "
                    '(stderr=subprocess.STDOUT, or the connection passed for fd 2), so its diagnostics — '
                    'which quote host paths — go straight to the guest. Pass stderr=DEVNULL or a file. '
                    '(Process(argv=...) refuses this at construction; here it can only be detected.)'
                )
            abnormal = _abnormal_stdio(conn)
            if abnormal:
                self.dispose(grace)
                raise ValueError(
                    f'the connection is not in ordinary-stdio shape ({", ".join(abnormal)}), and this '
                    'verdict already spawned its command, so it cannot be normalised without racing '
                    'the child. Leave the connection alone before Popen, or use Process(argv=...) and '
                    'let postern spawn it.'
                )
            return
        if self._proc is not None:
            # Not adopted, yet already holding a process: `_proc` assigned behind
            # the property's back, which skips every check in from_popen.
            raise ValueError(
                'this Process already holds a command but did not come from Process.from_popen(popen). '
                'A verdict describes one connection: build a fresh Process per connection, and adopt an '
                'existing Popen only through from_popen, which validates it.'
            )
        if self.argv is None:
            raise ValueError('Process() requires argv, or use Process.from_popen(popen)')
        _normalise_stdio(conn)
        fd = conn.fileno()
        self._proc = subprocess.Popen(  # noqa: S603 — fixed argv, no shell; guest bytes only ever reach stdin
            list(self.argv),
            # The descriptor, not the socket object: typeshed's _FILE does not admit
            # a socket. Same call — the fd becomes the command's 0 and 1, dup'd
            # before the close_fds sweep, and the socket object stays ours to close.
            stdin=fd,
            stdout=fd,
            stderr=self.stderr,
            cwd=self.cwd if self.cwd is not None else '/',
            env=dict(self.env) if self.env is not None else {'PATH': _MINIMAL_PATH},
            # Its own process group, so teardown reaps everything the command
            # started and not just the command.
            start_new_session=True,
        )
        self._capture_pgid()

    def dispose(self, grace: float) -> None:
        """Terminate, kill and reap the command's process group. Idempotent.

        Idempotence is load-bearing: `Commands.stop` disposes of what is in
        flight and the per-connection ``finally`` disposes of what it was handed, so
        both may reach the same verdict. A second reaping pass would signal a group
        whose leader had already been waited — a pid the kernel may reuse, and every
        verdict mints a session leader, so the stale ``SIGKILL`` could land on
        another connection's command.

        A verdict that never reached :meth:`_attach` has nothing to reap.
        """
        command = self._take_command()
        if command is None:
            return
        try:
            proc, pgid = command
            _reap(proc, grace, pgid)
        except Exception:  # noqa: BLE001 — teardown must not raise; the log is the report
            # A reap that fails leaves a live subprocess nothing tracks any longer,
            # so the host's process table grows silently. Never fatal to teardown.
            log.warning('failed to reap the command for a stream verdict', exc_info=True)

    def _take_command(self) -> tuple[subprocess.Popen[bytes], int | None] | None:
        """The command and its process group, for the one caller that reaps them; None for any other."""
        with self._lock:
            if self._disposed:
                return None
            self._disposed = True
        return None if self._proc is None else (self._proc, self._pgid)


Chooser = Callable[[Stream], 'Process | None']


class Commands:
    """One launch's commands on one hatch: the verdict behind each of its connections.

    :meth:`serve` runs on the thread a connection is served on, and :meth:`stop`
    on the thread that ends the launch, so the bookkeeping is locked.
    """

    def __init__(self, choose: Chooser, *, hatch: str, token: bytes, grace: float) -> None:
        self._choose = choose
        self._hatch = hatch
        self._token = token
        self._grace = grace
        self._lock = threading.Lock()
        self._live: dict[socket.socket, Process | None] = {}
        self._stopping = False

    def serve(self, conn: socket.socket) -> None:
        """Serve one guest connection to its end. Never raises; the caller closes ``conn``."""
        # A hostile connection must never take its thread down.
        verdict: Process | None = None
        try:
            # Tracked *before* the verdict: a chooser is entitled to read a preamble,
            # and until this connection is in _live, stop() cannot dispose of it.
            self._track(conn, None)
            verdict = self._choose(Stream(conn, self._hatch, self._token))
            if verdict is not None and not verdict._claim():  # noqa: SLF001 — this class owns the verdict's lifecycle
                # Another connection's verdict. Forget it *before* raising: the
                # `finally` below would otherwise dispose of that connection's live
                # command. This one takes the refusal path.
                verdict = None
                raise ValueError('a Process verdict is single-use; this one is already attached to a connection')
            if verdict is not None:
                # Inside the try, so a refused verdict is contained to this
                # connection like any other chooser failure.
                verdict._attach(conn, self._grace)  # noqa: SLF001 — this class owns the verdict's lifecycle
            self._track(conn, verdict)
            if verdict is None:
                # A raw stream has no way to say "no", so a refusal is end-of-stream
                # and nothing else — no diagnostic, which here would be host state.
                # DEBUG: a chooser that refuses by policy is working correctly, and
                # the guest picks the rate.
                log.debug('handler refused a connection on hatch %s', self._hatch)
                drain(conn, self._grace)
            else:
                _await_command(verdict)
        except Exception as exc:  # noqa: BLE001 — hostile input; contain it to this connection
            if isinstance(exc, ConnectionAbortedError) and self._stopping:
                # _track's teardown refusal, not a chooser failure: the launch ended
                # with this connection in flight. The guest picks how many fire.
                log.debug('the launch ended with a connection in flight on hatch %s', self._hatch)
            else:
                _log.report_handler_failure(log, self._hatch, exc)
            drain(conn, self._grace)
        finally:
            # The verdict must not outlive the connection: an abandoned subprocess
            # lets a guest reconnecting in a loop grow the host's process table.
            self._untrack(conn)
            _dispose(verdict, self._grace)

    def _track(self, conn: socket.socket, verdict: Process | None) -> None:
        with self._lock:
            stopping = self._stopping
            if not stopping:
                self._live[conn] = verdict
        if stopping:
            # stop() already ran; do not let a verdict slip past its teardown. Outside the lock: reaping waits.
            _dispose(verdict, self._grace)
            raise ConnectionAbortedError('the launch has ended')

    def _untrack(self, conn: socket.socket) -> None:
        with self._lock:
            self._live.pop(conn, None)

    def stop(self, conns: Sequence[socket.socket]) -> None:
        """End what is in flight on ``conns``: shut each down, and reap the commands behind them.

        The sockets first, so a command reading one sees EOF, then the commands
        themselves: reaping is what releases the thread parked waiting for each,
        since a command the guest was keeping alive would otherwise hold that
        thread and its slot for good. The commands are terminated together and
        share one ``grace``, so this takes ``grace`` however many there are.
        """
        with self._lock:
            self._stopping = True
            verdicts = [self._live.pop(conn, None) for conn in conns]
        for conn in conns:
            unblock(conn)
        _dispose_all(verdicts, self._grace)


# --------------------------------------------------------------------------- #
# Splicing                                                                      #
# --------------------------------------------------------------------------- #
def check_stderr(stderr: int | None) -> None:
    """Refuse the two ``stderr`` values that cannot work on this surface.

    ``PIPE`` deadlocks: nothing drains it, so a command that fills the 64 KiB pipe
    blocks in ``write(2)`` for ever and never exits, pinning the connection's slot
    until its launch ends. ``STDOUT`` discloses: stdout *is* the guest's
    socket, so merging fd 2 into it relays the command's diagnostics — which quote
    host state — straight to the guest.
    """
    if stderr == subprocess.PIPE:
        raise ValueError(
            'stderr=subprocess.PIPE is not supported: nothing drains it, so the command deadlocks. '
            'Use DEVNULL (the default), or pass a file/fd to keep the diagnostics.'
        )
    if stderr == subprocess.STDOUT:
        raise ValueError(
            'stderr=subprocess.STDOUT is not supported: stdout is the guest socket, so merging fd 2 '
            'into it hands the guest the command diagnostics (host paths included). '
            'Use DEVNULL (the default), or pass a file/fd to keep them host-side.'
        )


def _normalise_stdio(conn: socket.socket) -> None:
    """Put ``conn`` in the shape ordinary (non-pty) stdin/stdout has. Never raises.

    A command's fds 0 and 1 are ``dup2``s of *this* open file description, so its
    file status flags and its socket options are shared, not copied: whatever a
    chooser configured on the connection is what the command runs with. Ordinary
    stdio is blocking, has no signal-driven I/O and has no I/O timeouts, so that is
    what the command gets.

    ``SO_LINGER`` is excluded: close semantics carry the disposition signal the
    guest reads. So are ``SO_RCVBUF``/``SO_SNDBUF``, ``SO_MARK``, ``SO_PRIORITY``
    (sizes and routing hints, which a chooser that sets them means to set) and
    ``SO_PEEK_OFF`` (``MSG_PEEK`` only, which ordinary stdio never uses).
    """
    fd = conn.fileno()
    with contextlib.suppress(OSError, ValueError):
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        if flags & _HANDOVER_CLEAR_FL:
            fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~_HANDOVER_CLEAR_FL)
    # Zeroed so no stale owner or signal number survives the handover.
    with contextlib.suppress(OSError, ValueError):
        fcntl.fcntl(fd, fcntl.F_SETOWN, 0)
    if _F_SETSIG is not None:
        with contextlib.suppress(OSError, ValueError):
            fcntl.fcntl(fd, _F_SETSIG, 0)
    for opt in _TIMEOUT_OPTS:
        with contextlib.suppress(OSError, ValueError):
            current = conn.getsockopt(socket.SOL_SOCKET, opt, _TIMEVAL_MAX)
            if any(current):
                conn.setsockopt(socket.SOL_SOCKET, opt, bytes(len(current)))
    flag_opts = [(socket.SO_RCVLOWAT, 1), (socket.SO_OOBINLINE, 0)]
    if _SO_PASSCRED is not None:
        flag_opts.append((_SO_PASSCRED, 0))
    for opt, value in flag_opts:
        with contextlib.suppress(OSError, ValueError):
            conn.setsockopt(socket.SOL_SOCKET, opt, value)


def _stderr_is_the_connection(proc: subprocess.Popen[bytes] | None, conn: socket.socket) -> bool:
    """Whether an adopted command's fd 2 is the guest's connection. Never raises.

    ``subprocess`` keeps no record of the ``stderr`` argument it was given, so an
    adopted `Popen` built with ``stderr=subprocess.STDOUT`` is indistinguishable
    from one built with ``DEVNULL`` by inspecting the object — ``proc.stderr`` is
    ``None`` either way. The child is not: on Linux its fd 2 can be stat'd through
    ``/proc``, and an inode matching the connection's means fd 2 goes to the guest.

    Best-effort by construction — ``False`` where there is no ``/proc``, where the
    child has already exited, or on any error. Off Linux, `from_popen`'s docstring
    is the only guard.
    """
    if proc is None:
        return False
    try:
        target = os.fstat(conn.fileno())
        actual = os.stat(f'/proc/{proc.pid}/fd/2')
    except (OSError, ValueError):
        return False
    return (actual.st_dev, actual.st_ino) == (target.st_dev, target.st_ino)


def _abnormal_stdio(conn: socket.socket) -> list[str]:
    """Which of the normalised properties ``conn`` is not in. Never raises.

    Only reached for an adopted `Popen`, where the child is already running and
    normalising would race it, so this reports rather than repairs.
    """
    bad: list[str] = []
    with contextlib.suppress(OSError, ValueError):
        flags = fcntl.fcntl(conn.fileno(), fcntl.F_GETFL)
        for name in ('O_NONBLOCK', 'O_ASYNC', 'O_APPEND', 'O_DIRECT', 'O_NOATIME'):
            bit = getattr(os, name, 0)
            if bit and flags & bit:
                bad.append(name)
    for name, opt in zip(('SO_RCVTIMEO', 'SO_SNDTIMEO'), _TIMEOUT_OPTS, strict=True):
        with contextlib.suppress(OSError, ValueError):
            if any(conn.getsockopt(socket.SOL_SOCKET, opt, _TIMEVAL_MAX)):
                bad.append(name)
    return bad


def _dispose(verdict: Process | None, grace: float) -> None:
    """Release whatever a verdict was holding. Idempotent, never raises."""
    if verdict is not None:
        try:
            verdict.dispose(grace)
        except Exception:  # noqa: BLE001 — teardown must not raise; the log is the report
            log.warning('failed to dispose a stream verdict', exc_info=True)


def _dispose_all(verdicts: Sequence[Process | None], grace: float) -> None:
    """Release whatever the verdicts were holding, their commands sharing one ``grace``. Idempotent, never raises."""
    commands = []
    for verdict in verdicts:
        command = None if verdict is None else verdict._take_command()  # noqa: SLF001 — this module's own
        if command is not None:
            commands.append(command)
    try:
        _reap_all(commands, grace)
    except Exception:  # noqa: BLE001 — teardown must not raise; the log is the report
        log.warning('failed to reap the commands for %d stream verdicts', len(commands), exc_info=True)


def _readable(sock_or_fd: socket.socket | int, timeout: float) -> bool:
    """Wait for readability. ``selectors``, never ``select.select``.

    CPython's ``select()`` rejects any descriptor >= ``FD_SETSIZE`` (1024) with
    ``ValueError`` before it reaches the syscall, and the descriptor budget belongs
    to the controller. ``poll``/``kqueue`` have no such ceiling.
    """
    with contextlib.suppress(OSError, ValueError), selectors.DefaultSelector() as sel:
        sel.register(sock_or_fd, selectors.EVENT_READ)
        return bool(sel.select(timeout))
    return False


def drain(guest: socket.socket, grace: float) -> None:
    """Discard what the guest is still sending, bounded by ``grace``.

    On Linux, closing an ``AF_UNIX`` socket while bytes remain unread in its receive
    queue makes the kernel set ``ECONNRESET`` on the *peer* (``unix_release_sock``),
    so the guest's next read fails with a reset instead of reporting end-of-stream,
    and a client such as git reads that as a protocol error. Draining first turns the
    close into an orderly one. ``grace`` bounds the whole drain, so a guest that
    keeps writing for ever gives up its slot anyway, at the price of the reset it
    brought on itself.

    Does **not** touch the write side. Reached when a chooser refuses, when a
    chooser raises, and after a command has exited — in none of those is anything
    else going to read the socket.

    Waits on readability rather than ``settimeout``, which is per-socket and would
    outlive this call. Each wait is only ``_DRAIN_QUIET`` long, because an already
    empty receive queue is the answer rather than a reason to keep waiting.
    """
    deadline = time.monotonic() + grace
    with contextlib.suppress(OSError, ValueError):
        while (remaining := deadline - time.monotonic()) > 0:
            if not _readable(guest, min(_DRAIN_QUIET, remaining)):
                return  # nothing queued: closing now is already orderly
            if not guest.recv(_CHUNK):
                return


def unblock(sock: socket.socket) -> None:
    """Wake anything blocked on ``sock``, and tell its peer we are finished.

    ``close()`` does not do this on Linux — the descriptor goes away but a reader
    already inside the syscall stays there — and here the reader may be a *command*
    holding the same socket as its stdin, which a shutdown gives a clean EOF.
    """
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def _await_command(verdict: Process) -> None:
    """Wait for the command that owns the connection. Nothing is copied or drained.

    The command has the socket as fds 0 and 1, so the kernel is the data path and
    this only waits.

    It does **not** drain. `drain` suppresses a reset that is purely our own
    teardown artifact; here the reset is signal, since a command that died
    mid-request leaves the unread remainder queued while one that exited cleanly
    leaves an empty queue. Draining would report the former as a clean finish.

    Waits **without reaping**, which is what lets teardown still collect the
    command's process group: a plain ``wait()`` releases the leader's pid, and
    :func:`_reap` then declines to signal a group it can no longer prove is ours.
    """
    proc = verdict.proc
    if proc is None:  # never attached; nothing to wait for
        return
    if proc.returncode is not None:
        # Already waited — by `Commands.stop` racing this connection, or by a chooser that
        # adopted a finished `Popen`. Without this the kqueue tier below registers
        # EVFILT_PROC on a released pid, and once that pid is recycled the
        # registration succeeds against a stranger. `_exited` guards the same way.
        return
    if _WAITID is not None:
        try:
            _WAITID(_P_PID, proc.pid, _WEXITED | _WNOWAIT)
        except OSError:
            proc.wait()  # interrupted, or no such child: fall back
        return
    if _kq_exited(proc.pid, None) is not None:
        return
    proc.wait()


def _kq_exited(pid: int, timeout: float | None) -> bool | None:
    """Whether ``pid`` has exited, via ``kqueue``, **without reaping it**.

    ``None`` means kqueue cannot answer here (not this platform, or registration
    failed), so the caller falls through to the reaping fallback. ``timeout=None``
    blocks until the exit; ``0`` polls.

    Only ever called with our own unreaped child's pid: ``EVFILT_PROC`` reports an
    immediate ``NOTE_EXIT`` for a pid that does not exist at all, so on any other pid
    a ``True`` here would be meaningless.
    """
    if _KQUEUE is None or _KEVENT is None or _KQ_FILTER_PROC is None or _KQ_NOTE_EXIT is None:
        return None
    try:
        kq = _KQUEUE()
    except OSError:  # only if the platform claims kqueue and then refuses it
        return None
    try:
        event = _KEVENT(
            pid,
            filter=_KQ_FILTER_PROC,
            flags=_KQ_EV_ADD | _KQ_EV_ONESHOT,
            fflags=_KQ_NOTE_EXIT,
        )
        try:
            return bool(kq.control([event], 1, timeout))
        except OSError:
            return None
    finally:
        kq.close()


def _signal_group(proc: subprocess.Popen[bytes], pgid: int | None, sig: int) -> None:
    """Signal ``pgid`` if there is one; otherwise just ``proc``.

    ``pgid`` is ``None`` for a `Popen` a chooser built without
    ``start_new_session=True``: that process shares the controller's own group, and
    signalling that group would signal the controller.
    """
    if pgid is not None:
        with contextlib.suppress(OSError, AttributeError):
            os.killpg(pgid, sig)
            return
    with contextlib.suppress(OSError, ValueError):
        proc.send_signal(sig)


def _exited(proc: subprocess.Popen[bytes]) -> bool:
    """Whether the command has exited — **without reaping it**.

    ``poll()`` reaps, and reaping releases the leader's pid. A group id stays valid
    only while that pid is allocated, which an unreaped zombie guarantees, so a group
    kill issued after a ``poll()`` can land on a recycled pid — plausibly another
    connection's command, since every verdict mints a session leader.

    What this cannot answer: if another reaper in the controller has already
    collected the status, every tier reports "exited" indistinguishably from a clean
    exit. See "Teardown and its caveats" in the module docstring.
    """
    if proc.returncode is not None:
        return True
    if _WAITID is not None:
        try:
            return _WAITID(_P_PID, proc.pid, _WEXITED | os.WNOHANG | _WNOWAIT) is not None
        except OSError:
            return proc.poll() is not None
    kq = _kq_exited(proc.pid, 0)
    if kq is not None:
        return kq
    return proc.poll() is not None  # weaker: this reaps, so no group signal follows


def _wait_exited(proc: subprocess.Popen[bytes], grace: float) -> None:
    """Wait up to ``grace`` for the command to exit, **without reaping it**.

    ``Popen.wait(timeout=...)`` reaps, which releases the leader's pid and so the
    captured ``pgid`` (see :func:`_exited`), hence a poll on the non-reaping exit
    test. ``grace=0.0`` is a single check.
    """
    deadline = time.monotonic() + grace
    while not _exited(proc):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(_EXIT_POLL, remaining))


def _reap(proc: subprocess.Popen[bytes], grace: float, pgid: int | None = None) -> None:
    """:func:`_reap_all` for one command."""
    _reap_all([(proc, pgid)], grace)


def _reap_all(commands: Sequence[tuple[subprocess.Popen[bytes], int | None]], grace: float) -> None:
    """Terminate, then kill, then wait — never leave a child of the host running.

    ``commands`` are each a command and its process group. All are terminated
    before any is waited for, and ``grace`` is one wait for them together: ending a
    launch takes ``grace``, not ``grace`` for each command a guest left running.

    Signals the process *group*, not the process: a command that leaves a background
    child behind otherwise strands it, and — because that child inherited the guest's
    *socket* — strands the guest too, waiting for an end-of-stream that can never
    come. Two things bound that guarantee, both written up under "Teardown and its
    caveats" in the module docstring: it is skipped entirely if something else in the
    controller reaps arbitrary children, and it does not reach a grandchild that has
    left the group with ``setsid()``.

    ``SIGKILL`` goes to the group whenever the leader is confirmed gone and still
    unreaped, **not** only when the leader outlived ``grace``: a group member that
    ignores ``SIGTERM`` survives while the leader dies inside ``grace``, and it holds
    a dup of the guest's socket.

    The final ``wait()`` is untimed; it cannot hang, because it runs only after
    ``SIGKILL``.
    """
    # Signalling the group is only safe while we still hold the leader's pid: if
    # something already waited this Popen the pid may have been recycled.
    for proc, pgid in commands:
        if proc.returncode is None and not _exited(proc):
            _signal_group(proc, pgid, signal.SIGTERM)
    deadline = time.monotonic() + grace
    for proc, _ in commands:
        _wait_exited(proc, max(0.0, deadline - time.monotonic()))
    for proc, pgid in commands:
        if proc.returncode is None:
            # Either exited and not yet reaped, or still running past `grace`. Either
            # way an unreaped zombie pins the pid, so the group id is still valid.
            # The re-check matters because `_exited`'s last-resort tier reaps.
            _signal_group(proc, pgid, signal.SIGKILL)
        try:
            proc.wait()
        except Exception:  # noqa: BLE001 — teardown must not raise; the log is the report
            # The pid stays unreaped, so it lingers as a zombie for the controller's life.
            log.warning('failed to wait on pid %d after signalling it', proc.pid, exc_info=True)
        # stderr too: `check_stderr` refuses PIPE, but a chooser may build its own
        # Popen, and an unclosed read end leaks until the Popen is collected.
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError, ValueError):
                    pipe.close()
