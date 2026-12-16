"""Handlers: what serves a socket hatch's connections, and the handoff each launch gives one.

A `postern.tcp.TcpSocketHatch` is a TCP port on the guest's loopback and a
`postern.unix.UnixSocketHatch` a Unix socket in the guest. Each names a *handler*:
a callable that postern calls once per launch with that launch's `Handoff`, the
listening socket the guest connects to. The handler decides where the
connections are served. No byte passes through postern, and nothing of postern
runs in the guest to serve the hatch.

    handler(handoff) -> None

A handler is called once bwrap has set the launch's sandbox up and before the
guest's command starts, on the thread postern runs the launch on, so a launch
that bwrap cannot set up calls none. It must return promptly: the guest's
command waits for it. An exception from it fails the launch, unchanged. It must
not ``os.fork()``.

The handlers shipped here cover where a connection can be served:

* `to_service` hands the listener to a long-lived service in another process,
  over that service's control socket, where a `Receiver` takes it.
* `to_stdio` starts a command for each connection, with the connection as the
  command's stdin and stdout. `to_stdio_of` does the same with a command chosen
  per connection.
* `on_thread` calls a function of yours for each connection, on a thread.

The last three serve in the process that calls them: the controller, when a
hatch names one, or a service that gives one to `Receiver.serve`. postern accepts the connections on a
thread it starts for the launch and serves each on a thread of its own, at most
``max_conns`` at once per launch and hatch: nothing is shared between two
launches. When the launch's `postern.Process` is closed, the guest is stopped
first, so every connection reads end-of-stream; then postern shuts down the
connections still open, reaps the commands behind them, and waits up to 5
seconds for the threads to finish, logging at WARNING any that have not. A
closed launch therefore has nothing of its own left running, unless that
warning says otherwise.

Any other callable taking a `Handoff` is a handler too. The handoff is the
handler's once it returns: it closes it, or gives it to what will, when the
launch ends, which `Handoff.accept_connections` and `Handoff.control` report. postern
closes neither socket of a handoff a handler has taken, and waits for nothing
such a handler starts. A handoff whose handler raises is closed by postern.

    from postern import Sandbox
    from postern.handlers import Receiver, on_thread, to_service
    from postern.tcp import TcpSocketHatch

    # The service, in a process of its own:
    def handle(connection, launch_token):
        ...                                       # an ordinary TCP connection, closed on return

    with Receiver('/run/files/control.sock') as receiver:
        receiver.serve(on_thread(handle))         # until the receiver is closed

    # The controller:
    sandbox = Sandbox(profile, hatch=TcpSocketHatch(8080, to_service('/run/files/control.sock')))
    sandbox.run(['curl', 'http://127.0.0.1:8080/x'], launch_token=b'launch-17')

`Receiver.serve` calls the handler for each launch and ends what it started when
the launch does, as `postern.Sandbox` does in the controller. A service with an
accept loop of its own takes each handoff with `Receiver.receive`, and then owns
it:

    import threading

    from postern.handlers import HandoffError, Receiver

    with Receiver('/run/files/control.sock') as receiver:
        while True:
            try:
                handoff = receiver.receive()      # one per launch
            except HandoffError:
                continue                          # one bad control connection, not the receiver
            threading.Thread(target=serve, args=(handoff,)).start()

    def serve(handoff):
        with handoff.accept_connections() as connection_queue:   # closes the handoff on leaving
            for connection in connection_queue:                  # ends once the launch's Process is closed
                with connection:
                    try:
                        ...                                      # an ordinary TCP connection
                    except OSError:
                        pass                                     # the guest reset it: not the hatch's end

Such a service learns a launch has ended when postern closes that launch's control
connection, which it does when the launch's `postern.Process` is closed, not
when the guest exits. A guest's namespace going away does not close a socket in
it, so without that signal a service would hold every launch's listener for
good. An exception that leaves the ``accept_connections()`` block closes the handoff,
and the guest can raise one in a loop's body by resetting a connection: contain
it to the connection, as above, or the hatch is gone for the rest of the launch.

`Handoff.accept_connections` is for a thread per launch. Each connection it yields is
one `Handoff.accept` returned, which polls the listener and the control
connection, and accepts from the listener once a connection waits there. An
event loop uses neither: it registers `Handoff.listener` with its loop to
accept connections, and `Handoff.control` to learn the launch has ended (postern
closed it), then closes the handoff.

Trust model
-----------
Every byte on an accepted connection is the guest's: whatever serves it is a
server for untrusted clients, and what it can reach is what the guest can reach.
The listener is the capability. It belongs to one launch, so only that launch's
guest can connect to it, and connections from two launches arrive on two
`Handoff`s.

A `Handoff` says which launch a connection came from, not whose: it carries the
hatch's name or guest port, and the token the caller gave the launch
(``launch_token`` on `Sandbox.run` and the other launch methods; empty if it gave
none). postern chooses nothing in it and checks nothing of its meaning, and
anything that can reach a service's control socket can send any token. So a
token names a launch for a handler that already trusts where its handoffs come
from: one serving several launches at once can tell their listeners apart, or
look the token up in what the caller registered with it before the launch. It is
not a credential. One control socket grants the same authority to every launch
pointed at it. Where launches differ in what they may reach (one session's
files, say, and another's), give each scope a `Receiver` of its own, and the
service behind it only that scope's authority.

A control socket is the service's own: postern connects to it, and anything else
that can reach it can hand the service listeners too. `Receiver` makes it mode
0600 by default, and its directory should admit only the controller.

Each accepted connection is a descriptor in the process that serves it, and the
guest decides how many it opens. Bound the connections served per `Handoff`: a
`Handoff.accept` or `Receiver.receive` that runs out of descriptors waits for
some to free.

A TCP listener is dual-stack, so a guest connecting to 127.0.0.1 arrives as an
IPv6 socket from ``::ffff:127.0.0.1``. The peer address says nothing the listener
does not: every connection on it is that launch's guest.
"""

from __future__ import annotations

import array
import contextlib
import errno
import logging
import os
import select
import socket
import struct
import subprocess
import threading
import time
import typing
from collections.abc import Callable, Generator, Iterator, Mapping, Sequence

from postern import _log, _process, _stdio, _threads

# Bound as names for __all__ below to re-export; this module's own uses go through _stdio.
from postern._stdio import Process, Stream

log = logging.getLogger(__name__)

MAX_TOKEN = 256
# What `to_service` sends on a control connection, as one message with the listener: this header (the hatch's
# kind, its guest port or 0, and the lengths of its name and of the token), then the name, then the token.
_FRAME_HEADER = struct.Struct('>BHHH')
_KIND_TCP = 1
_KIND_UNIX = 2
# A Unix socket hatch's name is a path component of a sockaddr_un.
_MAX_NAME = 108
# How long a service has to take a handoff `to_service` sends it.
_SERVICE_TIMEOUT_S = 10.0
# How long a control connection may take to deliver its handoff; postern sends it whole on connecting.
_HANDOFF_TIMEOUT_S = 10.0
# Linux's: a peer's shutdown(SHUT_WR), which a hang-up's POLLHUP does not report.
_POLLRDHUP = typing.cast('int', getattr(select, 'POLLRDHUP', 0))
# The pause before accepting again while this process is out of descriptors or of threads.
_ACCEPT_RETRY_S = 0.05
# Connections one launch is served at once on one hatch; gates accepting, not dispatch.
_DEFAULT_MAX_CONNS = 8
# How long ending a launch waits for the threads that serve its connections.
_END_TIMEOUT_S = 5.0
# What a connection raises once its peer has gone away, which a guest does at will.
_PEER_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


class HandoffError(Exception):
    """A control connection did not carry a handoff: refused, and the `Receiver` serves on."""


class Handoff:
    """One launch's listener for one socket hatch, as its handler receives it.

    Use it or :meth:`connections` as a context manager, or call :meth:`close`: it
    holds the listener and the launch's control connection. Whatever takes one
    owns it and closes it: the handler postern calls with it, as the service a
    `Receiver` returns one to. postern hangs up the control connection when the
    launch ends, and closes nothing under its owner.

    Attributes:
        name: A Unix socket hatch's name. None for a TCP socket hatch.
        guest_port: The port the guest connects to on a TCP socket hatch. None
            for a Unix socket hatch.
        token: The token the caller gave the launch, as it gave it; empty where it
            gave none. Anything that can reach a control socket can send any
            token: it names the launch for a handler, and proves nothing.
        listener: The listening socket, non-blocking: a TCP one is in the guest's
            network namespace. Readable when a guest connection waits to be
            accepted.
        control: The launch's control connection. Readable, closed by postern,
            when the launch ends. An event loop watches it for that, and the listener
            for connections, in place of :meth:`accept`.
    """

    def __init__(
        self,
        listener: socket.socket,
        control: socket.socket,
        token: bytes = b'',
        *,
        name: str | None = None,
        guest_port: int | None = None,
    ) -> None:
        """Hold one launch's ``listener`` and ``control`` connection for the hatch ``name`` or ``guest_port``.

        Raises:
            TypeError: If ``token`` is not bytes.
            ValueError: If ``token`` is longer than `MAX_TOKEN`, or other than one
                of ``name`` and ``guest_port`` is given.
        """
        check_token(token)
        if (name is None) == (guest_port is None):
            raise ValueError('a handoff is for a Unix socket hatch (name) or a TCP one (guest_port): give one of them')
        self.name = name
        self.guest_port = guest_port
        self.token = token
        self.listener = listener
        self.control = control
        # What a shipped handler started for the launch, ended in `handing` when the launch does.
        self._endings = contextlib.ExitStack()
        # close() frees the descriptors only once no accept() is polling them, so none polls a reused number.
        self._lock = threading.Lock()
        self._waiting = 0
        self._closing = False

    def accept(self) -> socket.socket | None:
        """Wait for the guest's next connection, for a handler with a thread per launch.

        Polls the listener and the control connection, and accepts from the
        listener once a connection waits there. A connection lost between the poll
        and the accept, taken by another thread or reset by the guest, is waited
        past, as is this process running out of descriptors.

        Returns:
            The connection, blocking. None once the launch has ended, or the
            handoff was closed: a connection that arrived and was not yet taken by
            then is closed with the listener.

        Raises:
            ValueError: If a message followed the handoff on the control connection.
        """
        with self._lock:
            if self._closing:
                return None
            self._waiting += 1
        try:
            return self._wait()
        finally:
            with self._lock:
                self._waiting -= 1
                release = self._closing and not self._waiting
            if release:
                self._release()

    @contextlib.contextmanager
    def accept_connections(self) -> Generator[Iterator[socket.socket], None, None]:
        """The guest's connections in turn, for a handler with a thread per launch; closes the handoff on leaving.

        Yields:
            An iterator of :meth:`accept`'s connections, each blocking and the
            caller's to close. It ends once the launch has ended (its
            `postern.Process` was closed) or the handoff was closed, and raises
            what :meth:`accept` raises. It learns either only when asked for the
            next connection: one being served is not interrupted.
        """
        with self:
            yield iter(self.accept, None)

    def _wait(self) -> socket.socket | None:
        poller = select.poll()
        poller.register(self.listener, select.POLLIN)
        poller.register(self.control, select.POLLIN)
        while True:
            events = dict(poller.poll())
            if self._closing:
                return None
            if self.control.fileno() in events:
                if _more_queued(self.control):
                    raise ValueError('unexpected message on a handoff control connection')
                return None
            connection = self._try_accept()
            if connection is not None:
                return connection

    def _try_accept(self) -> socket.socket | None:
        """The next connection, or None to wait again."""
        try:
            connection, _ = self.listener.accept()
        except (BlockingIOError, ConnectionAbortedError):
            return None  # taken by another thread, or the guest's dial died in the handshake
        except OSError as exc:
            if exc.errno not in (errno.EMFILE, errno.ENFILE):
                raise
            # Out of descriptors here, which the guest cannot cause past the cap on its connections; its dial waits
            # in the backlog. The pause bounds this at 1/_ACCEPT_RETRY_S lines a second.
            log.warning('%s: accept() failed for want of descriptors: %s; retrying', _described(self), exc)
            time.sleep(_ACCEPT_RETRY_S)
            return None
        connection.setblocking(True)
        return connection

    def close(self) -> None:
        """Close the listener and the control connection, ending any :meth:`accept` waiting on them. Idempotent."""
        with self._lock:
            if self._closing:
                return
            self._closing = True
            # poll() does not wake for a descriptor closed under it; a hang-up on the control connection does.
            with contextlib.suppress(OSError):
                self.control.shutdown(socket.SHUT_RDWR)
            release = not self._waiting
        if release:
            self._release()

    def _release(self) -> None:
        self.listener.close()
        self.control.close()

    def __enter__(self) -> typing.Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class Receiver:
    """A service's control socket: where `to_service` hands it each launch's listener.

    An ``AF_UNIX`` ``SOCK_SEQPACKET`` socket, so a handoff arrives as one message,
    whole or not at all; a stream connection is refused. Binds ``path`` on
    construction and sets its ``mode``, 0600 by default: postern connects as the
    controller, so widen it only for a controller at another uid. The directory it lies in
    decides who may reach it as well. Use it as a context manager, or call
    :meth:`close`, which also removes the socket file.

    :meth:`serve` gives each launch's handoff to a handler and ends the launch
    for it. :meth:`receive` returns one to a service that serves it itself.
    """

    def __init__(self, path: str | os.PathLike[str], *, mode: int = 0o600) -> None:
        self.path = os.fspath(path)
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            self._socket.bind(self.path)
            os.chmod(self.path, mode)
            self._socket.listen()
        except BaseException:
            self._socket.close()
            raise
        # close() frees the descriptor only once no receive() uses it, so none accepts on a reused number.
        self._lock = threading.Lock()
        self._waiting = 0
        self._closing = False
        self._taking: set[socket.socket] = set()

    def receive(self) -> Handoff:
        """Wait for postern's next launch and take its listener.

        Returns:
            The launch's `Handoff`, which the caller now owns.

        Raises:
            HandoffError: If a control connection did not carry exactly one
                listening socket of its hatch's kind and one whole frame of this
                format within a bounded time, or failed while it was read. Only
                that connection is refused.
            OSError: If the receiver was closed, before or during the wait, or
                cannot accept. Running out of descriptors is waited out, not raised.
        """
        with self._lock:
            if self._closing:
                raise OSError(errno.EBADF, 'the receiver is closed')
            self._waiting += 1
        try:
            return self._receive()
        finally:
            with self._lock:
                self._waiting -= 1
                release = self._closing and not self._waiting
            if release:
                self._socket.close()

    def _receive(self) -> Handoff:
        control = self._accept()
        with self._lock:
            if self._closing:
                control.close()
                raise OSError(errno.EBADF, 'the receiver was closed')
            self._taking.add(control)
        try:
            control.settimeout(_HANDOFF_TIMEOUT_S)
            handoff = _take(control)
            control.settimeout(None)
        except (ValueError, OSError) as exc:
            control.close()
            if self._closing:
                raise OSError(errno.EBADF, 'the receiver was closed') from exc
            raise HandoffError(f'refused a control connection: {exc}') from exc
        except BaseException:
            control.close()
            raise
        finally:
            with self._lock:
                self._taking.discard(control)
                closed = self._closing
        if closed:
            handoff.close()  # close() shut its control connection down, so it would read as a launch that had ended
            raise OSError(errno.EBADF, 'the receiver was closed')
        return handoff

    def _accept(self) -> socket.socket:
        while True:
            try:
                control, _ = self._socket.accept()
            except ConnectionAbortedError:
                continue
            except OSError as exc:
                if exc.errno not in (errno.EMFILE, errno.ENFILE):
                    raise
                # Out of descriptors, which guests' connections can cause: wait, not end every launch's handoffs.
                time.sleep(_ACCEPT_RETRY_S)
                continue
            return control

    def serve(self, handler: Callable[[Handoff], None]) -> None:
        """Give each launch's handoff to ``handler`` until the receiver is closed, and end each launch for it.

        What `postern.Sandbox` does with a hatch's handler in the controller, done
        in a service. Each launch gets a thread, on which ``handler`` is called
        with the launch's `Handoff` under the rules a hatch's handler is called
        under. What it started is ended when the launch ends, or when the receiver
        is closed, as closing the launch's `postern.Process` ends it in a
        controller. So `on_thread`, `to_stdio` and `to_stdio_of` serve here as they
        do there: at most ``max_conns`` connections at once per launch, each closed
        when it is done with, their commands reaped and their threads waited for.

        A control connection that carried no handoff is logged at WARNING and
        passed over. So is a launch whose ``handler`` raised: its listener is
        closed, and the guest's connections to it are refused.

        Blocks until another thread closes the receiver, and then until every
        launch it was serving has been ended. An exception raised in the calling
        thread, a ``KeyboardInterrupt`` or what a signal handler raises, ends them
        too and passes through. A signal handler must not call :meth:`close`
        itself: it runs in the thread that may hold the receiver's lock.

        Args:
            handler: Called once per launch, on that launch's thread.

        Raises:
            TypeError: If ``handler`` is not callable.
            OSError: If the receiver cannot accept. Its being closed is not an
                error: this returns.
        """
        if not callable(handler):
            raise TypeError(f'Receiver.serve(handler) takes a callable taking a Handoff, got {handler!r}')
        launches: list[threading.Thread] = []
        ours, theirs = socket.socketpair()
        with theirs:
            try:
                with ours:  # leaving hangs up on every launch's thread, which ends its launch
                    while (received := self._receive_one()) is not None:
                        launches = [thread for thread in launches if thread.is_alive()]
                        thread = _start_launch(handler, received, theirs)
                        if thread is not None:
                            launches.append(thread)
            finally:
                for thread in launches:
                    thread.join()

    def _receive_one(self) -> Handoff | None:
        """The next launch's handoff, past any control connection that carried none; None once closed."""
        while True:
            try:
                return self.receive()
            except HandoffError as exc:
                log.warning('control socket %s: %s', self.path, exc)
            except OSError:
                if self._closing:
                    return None
                raise

    def close(self) -> None:
        """Stop listening and remove the socket file, ending any :meth:`receive` waiting here. Idempotent."""
        with self._lock:
            if self._closing:
                return
            self._closing = True
            # close() does not wake a blocked accept() or recvmsg(), and accept() keeps the descriptor number it
            # reserved; shutdown wakes both.
            for sock in (self._socket, *self._taking):
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            release = not self._waiting
        try:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.path)
        finally:
            if release:
                self._socket.close()

    def __enter__(self) -> typing.Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _take(control: socket.socket) -> Handoff:
    """Read one handoff from ``control``: the hatch it is for, the launch's token and its listener."""
    received, fds, cut = _process.recv_fds(control, _FRAME_HEADER.size + _MAX_NAME + MAX_TOKEN, 1)
    try:
        parsed = None if len(fds) != 1 or cut or _more_queued(control) else _parse(received)
        if parsed is None:
            raise ValueError(f'malformed handoff: {len(received)} bytes with {len(fds)} descriptors')
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise
    name, port, token = parsed
    try:
        listener = socket.socket(fileno=fds[0])
    except OSError:
        os.close(fds[0])
        raise
    families = (socket.AF_UNIX,) if port is None else (socket.AF_INET, socket.AF_INET6)
    if (
        listener.family not in families
        or listener.type != socket.SOCK_STREAM
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
    ):
        listener.close()
        kind = 'Unix' if port is None else 'TCP'
        raise ValueError(f'a handoff for a {kind} socket hatch carried something other than a listening {kind} socket')
    listener.setblocking(False)
    return Handoff(listener, control, token, name=name, guest_port=port)


def _parse(message: bytes) -> tuple[str | None, int | None, bytes] | None:
    """The hatch name or guest port, and the token, of a handoff ``message``; None if it is not one of this format."""
    if len(message) < _FRAME_HEADER.size:
        return None
    kind, port, name_length, token_length = _FRAME_HEADER.unpack_from(message)
    if len(message) != _FRAME_HEADER.size + name_length + token_length or token_length > MAX_TOKEN:
        return None
    token = message[_FRAME_HEADER.size + name_length :]
    if kind == _KIND_TCP and 1 <= port <= 65535 and not name_length:
        return None, port, token
    if kind == _KIND_UNIX and not port and 1 <= name_length <= _MAX_NAME:
        try:
            return message[_FRAME_HEADER.size :][:name_length].decode('ascii'), None, token
        except UnicodeDecodeError:
            return None
    return None


def check_token(token: bytes) -> None:
    """Raise unless ``token`` is one a launch may carry: bytes, at most `MAX_TOKEN` of them.

    Raises:
        TypeError: If ``token`` is not bytes (a bytearray or memoryview included).
        ValueError: If it is longer than `MAX_TOKEN`.
    """
    if not isinstance(token, bytes):
        raise TypeError(f'a launch token is bytes, got {type(token).__name__}')
    if len(token) > MAX_TOKEN:
        raise ValueError(f'a launch token is at most {MAX_TOKEN} bytes, got {len(token)}')


def check_handler(hatch: str, handler: object) -> None:
    """Raise unless ``handler`` is one a hatch of the class named ``hatch`` may be given: a callable.

    Raises:
        TypeError: If it is not callable. A path, which is how a service's control
            socket is named, is made a handler by `to_service`.
    """
    if not callable(handler):
        raise TypeError(
            f'{hatch}.handler must be a callable taking a postern.handlers.Handoff, got {handler!r}; '
            'for a service listening on a control socket, pass postern.handlers.to_service(path)'
        )


def _more_queued(control: socket.socket) -> bool:
    """Whether a message waits on ``control`` past the handoff, which postern never sends."""
    poller = select.poll()
    poller.register(control, select.POLLIN | _POLLRDHUP)
    events = sum(revents for _, revents in poller.poll(0))
    if not events & select.POLLIN:
        return False
    if not events & (select.POLLHUP | _POLLRDHUP):
        return True  # the peer can still send, so this is a message: an empty one reads as b'', as a hang-up does
    # Hung up, so the launch has ended. An empty message before the hang-up cannot be told from it, and ends nothing
    # that has not ended; one with bytes in it is refused.
    return bool(control.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT))


def _hang_up(connection: socket.socket) -> None:
    """Close ``connection`` so that its peer reads the hang-up at once.

    ``close()`` alone drops this process's descriptor, and the peer reads nothing
    while another holds one for the same socket, as a child forked during the
    launch does. ``shutdown()`` acts on the socket itself.
    """
    with contextlib.suppress(OSError):
        connection.shutdown(socket.SHUT_RDWR)
    connection.close()


def _described(handoff: Handoff) -> str:
    """The hatch ``handoff`` is for, as a log line or an error names it."""
    if handoff.name is not None:
        return f'Unix socket hatch {handoff.name}'
    return f'TCP socket hatch {handoff.guest_port}'


@contextlib.contextmanager
def handing(
    handler: Callable[[Handoff], None],
    listener: socket.socket,
    token: bytes = b'',
    *,
    name: str | None = None,
    guest_port: int | None = None,
) -> Generator[None, None, None]:
    """Give ``handler`` one launch's ``listener``, and end the launch for it when the block is left.

    How `postern.Sandbox` calls a handler, and how a test can call one with a
    listener of its own.

    Leaving the block hangs up the control connection the `Handoff` watches, then
    ends what a shipped handler started for the launch, which waits a bounded
    time for it. The handoff is the handler's to close, and each shipped one does.

    Args:
        handler: Called with the launch's `Handoff` before the block is entered,
            and its owner once it returns. An exception from it passes through
            unchanged, once the handoff is closed.
        listener: A listening socket, which the handoff takes.
        token: The launch token, at most `MAX_TOKEN` bytes.
        name: The Unix socket hatch ``listener`` is for.
        guest_port: The TCP socket hatch ``listener`` is for; one of the two.

    Raises:
        TypeError: If ``token`` is not bytes.
        ValueError: If ``token`` is longer than `MAX_TOKEN`, or other than one of
            ``name`` and ``guest_port`` is given.
    """
    with contextlib.ExitStack() as unhanded:
        unhanded.enter_context(listener)
        ours, theirs = socket.socketpair()
        unhanded.enter_context(theirs)
        unhanded.enter_context(ours)
        listener.setblocking(False)
        handoff = Handoff(listener, theirs, token, name=name, guest_port=guest_port)
        unhanded.pop_all()  # the handoff holds the listener and its end of the control connection
    taken = False
    try:
        handler(handoff)
        taken = True
        log.info('%s serving', _described(handoff))
        yield
    finally:
        _hang_up(ours)  # the control connection hangs up, which says the launch has ended
        try:
            handoff._endings.close()  # noqa: SLF001 — this module's own
        finally:
            if not taken:
                handoff.close()
        if taken:
            log.info('%s stopped', _described(handoff))


def _start_launch(
    handler: Callable[[Handoff], None], received: Handoff, ending: socket.socket
) -> threading.Thread | None:
    """Start the thread that serves one launch in a service; None, with ``received`` closed, if it cannot be started."""
    wake = ending.dup()  # the thread's own, so no descriptor is closed under a poll in another thread
    thread = threading.Thread(
        target=_serve_launch, args=(handler, received, wake), name=f'postern-{_hatch(received)}-launch', daemon=True
    )
    try:
        thread.start()
    except RuntimeError as exc:
        wake.close()
        received.close()
        log.warning('%s: cannot start a thread to serve the launch: %s', _described(received), exc)
        return None
    return thread


def _serve_launch(handler: Callable[[Handoff], None], received: Handoff, wake: socket.socket) -> None:
    """Serve one launch in a service: `handing` for as long as the launch's control connection and ``wake`` stay up."""
    control = received.control
    with wake, control:
        try:
            with handing(
                handler, received.listener, received.token, name=received.name, guest_port=received.guest_port
            ):
                poller = select.poll()
                poller.register(control, select.POLLIN)
                poller.register(wake, select.POLLIN)
                poller.poll()
                if _more_queued(control):
                    log.warning('%s: unexpected message on the control connection', _described(received))
        except Exception:  # noqa: BLE001 — one launch's failure, reported; the service serves the others
            log.warning('%s: failed to serve the launch', _described(received), exc_info=True)


def to_service(path: str | os.PathLike[str], *, timeout: float = _SERVICE_TIMEOUT_S) -> Callable[[Handoff], None]:
    """A handler that hands each launch's listener to the service whose control socket is ``path``.

    The service, a process of its own, takes each with a `Receiver` listening at
    ``path`` and accepts the guest's connections itself. postern keeps the
    launch's control connection to it open until the launch ends, and holds no
    listener meanwhile.

    Args:
        path: The control socket a `Receiver` listens on.
        timeout: Seconds postern has to connect to it and send the handoff, past
            which the launch fails with ``ConnectionError``. It covers reaching a
            listening socket, not the service taking the handoff: a connection
            waits in the socket's backlog, so a service that listens and never
            calls `Receiver.receive` fails no launch until the backlog is full.

    Returns:
        The handler, for `postern.tcp.TcpSocketHatch` or
        `postern.unix.UnixSocketHatch`.
    """
    service = os.fspath(path)

    def handler(handoff: Handoff) -> None:
        control = _send(service, handoff, timeout)
        handoff._endings.callback(_hang_up, control)  # noqa: SLF001 — this module's own
        handoff.close()  # the service holds the listener now

    return handler


def _send(service: str, handoff: Handoff, timeout: float) -> socket.socket:
    """Send ``handoff``'s listener, hatch and token to the `Receiver` at ``service``.

    Returns:
        The launch's control connection to the service, the caller's to close.

    Raises:
        ConnectionError: If the control socket cannot be reached in ``timeout`` seconds.
    """
    name = b'' if handoff.name is None else handoff.name.encode('ascii')
    kind = _KIND_TCP if handoff.name is None else _KIND_UNIX
    message = _FRAME_HEADER.pack(kind, handoff.guest_port or 0, len(name), len(handoff.token)) + name + handoff.token
    control = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        control.settimeout(timeout)
        try:
            control.connect(service)
            control.sendmsg(  # one seqpacket message: sent whole or not at all
                [message],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [handoff.listener.fileno()]))],
            )
        except OSError as exc:
            raise ConnectionError(f'{_described(handoff)}: cannot hand the listener to {service!r}: {exc}') from exc
        control.settimeout(None)
    except BaseException:
        control.close()
        raise
    return control


def _hatch(handoff: Handoff) -> str:
    """The hatch ``handoff`` is for, in a word: its name, or its guest port in decimal."""
    return handoff.name if handoff.name is not None else str(handoff.guest_port)


def _check_max_conns(max_conns: int) -> None:
    if isinstance(max_conns, bool) or not isinstance(max_conns, int):
        raise TypeError(f'max_conns must be an int, got {max_conns!r}')
    if max_conns < 1:
        raise ValueError(f'max_conns must be at least 1, got {max_conns}')


class _Connections:
    """One launch's connections on one hatch, each served on a thread of its own, at most ``max_conns`` at once.

    The cap gates *accepting*, not dispatch to a queue: a connection can live as
    long as the guest likes, so a queue of accepted connections would be a queue
    of this process's descriptors, and a guest that opens thousands would walk
    the controller to EMFILE while doing no work. At the cap the accept loop stops
    accepting, which leaves further connections in the kernel's backlog, where
    they cost this process nothing.
    """

    def __init__(
        self,
        handoff: Handoff,
        serve: Callable[[socket.socket], None],
        stop: Callable[[Sequence[socket.socket]], None],
        max_conns: int,
    ) -> None:
        """Start accepting ``handoff``'s connections.

        Args:
            handoff: The launch's handoff, closed when accepting stops.
            serve: Called on a connection's thread to serve it to its end; the
                connection is closed when it returns. It must not raise.
            stop: Called once by :meth:`end` with the connections still being
                served, to make each one's ``serve`` return.
            max_conns: Connections served at once.
        """
        self._handoff = handoff
        self._serve = serve
        self._stop = stop
        self._hatch = _hatch(handoff)
        self._slots = threading.Semaphore(max_conns)
        self._lock = threading.Lock()
        self._live: dict[socket.socket, threading.Thread] = {}
        self._ended = False
        # Daemons, so a launch nobody ended does not keep the interpreter from exiting; end() does the waiting.
        self._acceptor = threading.Thread(target=self._accept, name=f'postern-{self._hatch}-accept', daemon=True)
        self._acceptor.start()

    def _accept(self) -> None:
        with self._handoff:
            while self._accept_one():
                pass

    def _accept_one(self) -> bool:
        """Wait for a slot and then a connection, and start its thread. False once there are no more to accept."""
        # The slot before the connection: one not yet accepted costs no descriptor here.
        self._slots.acquire()
        if self._ended:
            return False
        try:
            connection = self._handoff.accept()
        except (OSError, ValueError) as exc:
            log.warning('%s stopped accepting: %s', _described(self._handoff), exc)
            return False
        if connection is None:
            return False
        thread = threading.Thread(target=self._run, args=(connection,), name=f'postern-{self._hatch}-conn', daemon=True)
        with self._lock:
            if self._ended:
                connection.close()
                return False
            try:
                thread.start()
            except RuntimeError as exc:
                failure = exc
            else:
                self._live[connection] = thread
                return True
        connection.close()
        self._slots.release()
        log.warning('%s: cannot start a thread for a connection: %s; retrying', _described(self._handoff), failure)
        time.sleep(_ACCEPT_RETRY_S)
        return True

    def _run(self, connection: socket.socket) -> None:
        try:
            self._serve(connection)
        finally:
            with self._lock:
                self._live.pop(connection, None)
            with contextlib.suppress(OSError):
                connection.close()
            self._slots.release()

    def end(self) -> None:
        """Stop accepting, end what is in flight, and wait a bounded time for the threads.

        Called once the launch's control connection has hung up, which is what
        ends the accept loop's wait for a connection.
        """
        with self._lock:
            self._ended = True
            live = dict(self._live)
        self._slots.release()  # an accept loop waiting at the cap
        self._stop(list(live))
        running = _threads.outliving([self._acceptor, *live.values()], time.monotonic() + _END_TIMEOUT_S)
        if running:
            log.warning(
                '%s: %d thread(s) still serving %g s after the launch ended',
                _described(self._handoff),
                running,
                _END_TIMEOUT_S,
            )


def on_thread(
    handle: Callable[[socket.socket, bytes], None], *, max_conns: int = _DEFAULT_MAX_CONNS
) -> Callable[[Handoff], None]:
    """A handler that serves each of the guest's connections by calling ``handle`` on a thread.

        handle(connection, launch_token) -> None

    ``connection`` is the accepted socket, blocking, and ``launch_token`` the token
    the caller gave the launch. ``handle`` serves the connection and returns when
    it is done with it: postern closes the connection then, so there is no
    cleanup to forget and nothing to keep past the return. It need not watch for
    the launch ending, because the guest is stopped first, which is end-of-stream
    on every connection, and postern then shuts down any still open.

    ``handle`` runs on guest input. An exception from it drops that connection
    and is logged at WARNING, the traceback at DEBUG; the hatch serves on. The
    guest then reads end-of-stream: what it is still sending is discarded first,
    for up to 5 seconds. Two kinds of exception are the guest's doing and not a
    fault in ``handle``, and are logged at DEBUG only: a ``BrokenPipeError``,
    ``ConnectionResetError`` or ``ConnectionAbortedError``, which a guest that
    goes away mid-connection causes, and any exception once the launch has ended
    and postern has shut the connection down.

    Up to ``max_conns`` calls run at once for one launch, each on its own thread,
    and two launches share none, so ``handle`` is called concurrently wherever
    one object is given to more than one. It must not ``os.fork()``.

    Args:
        handle: Serves one connection.
        max_conns: Connections one launch is served at once. Further ones wait in
            the kernel's backlog, unaccepted, so this is the bound on the
            descriptors and threads one guest can hold here.

    Returns:
        The handler, for `postern.tcp.TcpSocketHatch` or
        `postern.unix.UnixSocketHatch`.

    Raises:
        TypeError: If ``handle`` is not callable, or ``max_conns`` not an int.
        ValueError: If ``max_conns`` is less than 1.
    """
    if not callable(handle):
        raise TypeError(f'on_thread(handle) takes a callable, got {handle!r}')
    _check_max_conns(max_conns)

    def handler(handoff: Handoff) -> None:
        hatch = _hatch(handoff)
        ended = threading.Event()

        def serve(connection: socket.socket) -> None:
            try:
                handle(connection, handoff.token)
            except Exception as exc:  # noqa: BLE001 — it runs on guest input; contain it to this connection
                # The guest picks how many of the first two fire, so neither is a WARNING.
                if ended.is_set():
                    log.debug('the launch ended with a connection in flight on hatch %s: %s', hatch, _log.Guest(exc))
                elif isinstance(exc, _PEER_GONE):
                    log.debug('a connection on hatch %s ended early: %s', hatch, _log.Guest(exc))
                else:
                    _log.report_handler_failure(log, hatch, exc)
                # So that the guest reads end-of-stream, as for a refusal, and not a reset for what it had sent.
                _stdio.drain(connection, _stdio.DEFAULT_GRACE)

        def stop(connections: Sequence[socket.socket]) -> None:
            ended.set()
            for connection in connections:
                _stdio.unblock(connection)

        connections = _Connections(handoff, serve, stop, max_conns)
        handoff._endings.callback(connections.end)  # noqa: SLF001 — this module's own

    return handler


def to_stdio_of(
    choose: Callable[[_stdio.Stream], _stdio.Process | None],
    *,
    max_conns: int = _DEFAULT_MAX_CONNS,
    grace: float = _stdio.DEFAULT_GRACE,
) -> Callable[[Handoff], None]:
    """A handler that starts, for each connection, the command ``choose`` picks for it.

        choose(stream) -> Process | None

    ``choose`` is called on the connection's thread with a `Stream`: the accepted
    connection, the hatch it arrived on and the launch's token. It returns
    ``Process(argv)`` to run that command with the connection as its stdin and
    stdout, or ``None`` to refuse, which the guest reads as end-of-stream. It owns
    all policy, and may read a bounded preamble first (`Stream.read_preamble`).
    `to_stdio` is the common case, one fixed command.

    postern spawns the command and owns its lifecycle: it waits for it, and when
    the connection or the launch ends terminates, kills and reaps its process
    group. The socket is the command's stdio, so the kernel moves the bytes and
    nothing here pumps them. ``choose`` runs on guest input: an exception from it
    drops that connection and is logged at WARNING.

    Args:
        choose: Picks one connection's command, or refuses it.
        max_conns: Connections one launch is served at once, each of which can
            hold a command, a socket and a thread for as long as the guest keeps
            it open. Further ones wait in the kernel's backlog, unaccepted, so
            this is the real bound on what one guest can pin.
        grace: Seconds to wait for a command to exit after ``SIGTERM`` before
            ``SIGKILL``, and for the guest to stop sending before a refused
            connection is closed. It bounds teardown, not the stream's lifetime.
            The commands still running when the launch ends are terminated
            together and share one such wait.

    Returns:
        The handler, for `postern.unix.UnixSocketHatch` or
        `postern.tcp.TcpSocketHatch`.

    Raises:
        TypeError: If ``choose`` is not callable, or ``max_conns`` not an int.
        ValueError: If ``max_conns`` is less than 1.
    """
    if not callable(choose):
        raise TypeError(
            f'to_stdio_of(choose) takes a callable, got {choose!r}; for one fixed command use to_stdio(argv)'
        )
    _check_max_conns(max_conns)

    def handler(handoff: Handoff) -> None:
        commands = _stdio.Commands(choose, hatch=_hatch(handoff), token=handoff.token, grace=grace)
        connections = _Connections(handoff, commands.serve, commands.stop, max_conns)
        handoff._endings.callback(connections.end)  # noqa: SLF001 — this module's own

    return handler


def to_stdio(
    argv: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    stderr: int | None = subprocess.DEVNULL,
    max_conns: int = _DEFAULT_MAX_CONNS,
    grace: float = _stdio.DEFAULT_GRACE,
) -> Callable[[Handoff], None]:
    r"""A handler that runs ``argv`` for each connection, with the connection as its stdin and stdout.

    The capability is the exact argv, fixed here and unreachable from the guest:
    guest bytes become the command's **stdin** and nothing else, so there is no
    quoting, no injection, and no way to reach a different repository or a different
    service. ``shell=False`` always. The socket is handed to the command as fds 0 and
    1, so the kernel moves every byte and there is no payload cap to tune.

    Args:
        argv: The command, as a list (never a string through a shell).
        env: Environment for the command. The default is a fixed minimal ``PATH``,
            not the host's environment, and not even the controller's ``PATH``,
            which routinely names the operator's home directory and tool installs,
            and would both leak that to a process fed attacker-controlled input and
            let ambient host state decide which binary ``argv[0]`` resolves to. Pass
            an explicit dict to add what the command needs, e.g.
            ``{'PATH': ..., 'GIT_PROTOCOL': 'version=2'}``.
        cwd: Working directory. Defaults to ``/`` rather than inheriting the controller's
            cwd, so the capability does not depend on where the controller was started.
        stderr: Where the command's **fd 2** goes; discarded by default. It must not
            be merged into the stream: a command's diagnostics quote host state
            (``fatal: '/srv/secrets/repo.git' does not appear to be a git
            repository``), so relaying them hands the guest a map of the host
            filesystem. Point it at a file or an fd to keep them.

            ``subprocess.STDOUT`` is refused for that reason, and
            ``subprocess.PIPE`` because nothing reads it, so a command that fills the
            pipe blocks in ``write(2)`` for ever and never exits, pinning the
            connection's slot until its launch ends.

            This covers fd 2 and nothing more. A command that multiplexes its own
            diagnostics onto **stdout** routes around it, and git does: ``git
            upload-archive`` reports the message above on its pkt-line sideband,
            host path included. Where the command has such a channel, keep the host
            path out of it: pass ``cwd`` and a bare basename in ``argv`` rather
            than an absolute path.
        max_conns: As for `to_stdio_of`.
        grace: As for `to_stdio_of`.

    Returns:
        The handler, for `postern.unix.UnixSocketHatch` or
        `postern.tcp.TcpSocketHatch`.

    Raises:
        TypeError: If ``max_conns`` is not an int.
        ValueError: If ``argv`` is empty, ``stderr`` is ``PIPE`` or ``STDOUT``, or
            ``max_conns`` is less than 1.

    Note:
        The command's own **stdin grammar** is part of the capability, and is the one
        thing this function cannot check for you. A fixed argv means guest bytes
        never become *this* process's argv; it does not mean they cannot become a
        *downstream* process's argv or a shell command, if the command you chose
        offers that. ``git upload-pack`` does not. ``sqlite3``
        (``.shell``/``.system``/``.import``), ``psql`` (``\!``, ``COPY … FROM
        PROGRAM``), ``mysql`` (``system``), ``ftp``, ``gdb`` and ``ed`` all do, and
        splicing any of them hands the guest host command execution however
        read-only the flags look. Choose a command whose stdin grants nothing beyond
        the capability you meant to grant.
    """
    # Eagerly, so a bad stderr fails when the handler is made rather than on the first connection.
    _stdio.check_stderr(stderr)
    command = list(argv)
    if not command:
        raise ValueError('to_stdio(argv) requires a command')

    def choose(_stream: _stdio.Stream) -> _stdio.Process:
        return _stdio.Process(command, cwd=cwd, env=env, stderr=stderr)

    return to_stdio_of(choose, max_conns=max_conns, grace=grace)


__all__ = [
    'MAX_TOKEN',
    'Handoff',
    'HandoffError',
    'Process',
    'Receiver',
    'Stream',
    'check_token',
    'handing',
    'on_thread',
    'to_service',
    'to_stdio',
    'to_stdio_of',
]
