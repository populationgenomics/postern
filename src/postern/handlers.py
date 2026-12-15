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

Any other callable taking a `Handoff` is a handler too. One that keeps the
handoff past its return must close it when the launch ends, which
`Handoff.accept` and `Handoff.control` report; postern waits for nothing such a
handler starts.

    import threading

    from postern import Sandbox
    from postern.handlers import HandoffError, Receiver, to_service
    from postern.tcp import TcpSocketHatch

    # The service, in a process of its own:
    with Receiver('/run/files/control.sock') as receiver:
        while True:
            try:
                handoff = receiver.receive()      # one per launch
            except HandoffError:
                continue                          # one bad control connection, not the receiver
            threading.Thread(target=serve, args=(handoff,)).start()

    def serve(handoff):
        with handoff:
            while (conn := handoff.accept()) is not None:   # None once the launch ends
                ...                                         # an ordinary TCP connection

    # The controller:
    sandbox = Sandbox(profile, forwards=[TcpSocketHatch(8080, to_service('/run/files/control.sock'))])
    sandbox.run(['curl', 'http://127.0.0.1:8080/x'], launch_token=b'launch-17')   # handoff.token

A service learns a launch has ended when postern closes that launch's control
connection, which it does when the run is closed. A guest's namespace going away
does not close a socket in it, so without that signal a service would hold every
launch's listener for good.

`Handoff.accept` is for a thread per launch: it polls the listener and the
control connection, and accepts from the listener once a connection waits there.
An event loop uses neither: it registers `Handoff.listener` with its loop to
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
import threading
import time
import typing
from collections.abc import Callable, Generator

from postern import _process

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
# The pause before accepting again while this process is out of descriptors.
_ACCEPT_RETRY_S = 0.05


class HandoffError(Exception):
    """A control connection did not carry a handoff: refused, and the `Receiver` serves on."""


class Handoff:
    """One launch's listener for one socket hatch, as its handler receives it.

    Use it as a context manager, or call :meth:`close`: it holds the listener and
    the launch's control connection. postern closes the one it gives a handler
    when the launch ends; a service owns the one its `Receiver` returns.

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
            time.sleep(_ACCEPT_RETRY_S)  # out of descriptors here; the guest's dial waits in the backlog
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
    """A handler's control socket: where postern hands it each launch's listener.

    An ``AF_UNIX`` ``SOCK_SEQPACKET`` socket, so a handoff arrives as one message,
    whole or not at all; a stream connection is refused. Binds ``path`` on
    construction and sets its ``mode``, 0600 by default: postern connects as the
    controller, so widen it only for a controller at another uid. The directory it lies in
    decides who may reach it as well. Use it as a context manager, or call
    :meth:`close`, which also removes the socket file.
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
        os.unlink(self.path)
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
    """Give ``handler`` one launch's ``listener`` for the block, and end the handoff when the block is left.

    How `postern.Sandbox` calls a handler, and how a test can call one with a
    listener of its own. ``listener`` is closed with the handoff.

    Leaving the block closes the control connection the `Handoff` watches, then
    ends what a shipped handler started for the launch, which waits a bounded
    time for it, then closes the handoff.

    Args:
        handler: Called with the launch's `Handoff` before the block is entered.
            An exception from it passes through unchanged, once the handoff is
            ended.
        listener: A listening socket, which the handoff takes.
        token: The launch token, at most `MAX_TOKEN` bytes.
        name: The Unix socket hatch ``listener`` is for.
        guest_port: The TCP socket hatch ``listener`` is for; one of the two.

    Raises:
        TypeError: If ``token`` is not bytes.
        ValueError: If ``token`` is longer than `MAX_TOKEN`, or other than one of
            ``name`` and ``guest_port`` is given.
    """
    with contextlib.ExitStack() as owned:
        owned.enter_context(listener)
        ours, theirs = socket.socketpair()
        owned.enter_context(theirs)
        owned.enter_context(ours)
        listener.setblocking(False)
        handoff = Handoff(listener, theirs, token, name=name, guest_port=guest_port)
        served = False
        try:
            handler(handoff)
            served = True
            log.info('%s serving', _described(handoff))
            yield
        finally:
            ours.close()  # the control connection hangs up, which says the launch has ended
            try:
                handoff._endings.close()  # noqa: SLF001 — this module's own
            finally:
                handoff.close()
            if served:
                log.info('%s stopped', _described(handoff))


def to_service(path: str | os.PathLike[str], *, timeout: float = _SERVICE_TIMEOUT_S) -> Callable[[Handoff], None]:
    """A handler that hands each launch's listener to the service whose control socket is ``path``.

    The service, a process of its own, takes each with a `Receiver` listening at
    ``path`` and accepts the guest's connections itself. postern keeps the
    launch's control connection to it open until the launch ends, and holds no
    listener meanwhile.

    Args:
        path: The control socket a `Receiver` listens on.
        timeout: Seconds the service has to take a connection on it, which fails
            the launch with ``ConnectionError`` when it does not.

    Returns:
        The handler, for `postern.tcp.TcpSocketHatch` or
        `postern.unix.UnixSocketHatch`.
    """
    service = os.fspath(path)

    def handler(handoff: Handoff) -> None:
        control = _send(service, handoff, timeout)
        handoff._endings.callback(control.close)  # noqa: SLF001 — this module's own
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
