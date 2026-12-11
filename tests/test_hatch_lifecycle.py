"""A hatch's ``start`` and ``close`` from different threads, for both adapters.

A launch starts its sandbox's hatches on the thread that launches. A worker that tears down closes them from another
thread, and under a launch it has abandoned, that launch's thread may not have reached its ``start`` yet. The hatch
has to end up serving nothing whichever call comes first.

A race test holds one call at a point inside the hatch and runs the other call against it. No bubblewrap needed: this
exercises the hatches, not the sandbox.
"""

from __future__ import annotations

import errno
import os
import pathlib
import socket
import tempfile
import threading
from collections.abc import Iterator
from concurrent import futures

import grpc
import pytest

from postern import grpc as grpc_hatch
from postern import stream

_DEADLINE = 10.0
# How long a second call gets to overtake a call that is held. It has to wait for the held call instead, so a test
# that holds one spends this long before it lets go.
_HEAD_START = 0.25
_ALLOWED = '/svc.Echo/Allowed'
_CLOSED = r'close\(\) is terminal'


class _HeldPoint:
    """A point inside a hatch where each call that reaches it waits for the test."""

    def __init__(self) -> None:
        self._arrivals = threading.Semaphore(0)
        self._released = threading.Event()

    def hold(self) -> None:
        """Wait here for the test. The calling thread is the one the hatch's method runs on."""
        self._arrivals.release()
        if not self._released.wait(_DEADLINE):
            raise TimeoutError('the test did not release the call it held')

    def reached(self, *, within: float = _DEADLINE) -> bool:
        """Whether one more call arrives at the point within ``within`` seconds."""
        return self._arrivals.acquire(timeout=within)

    def release(self) -> None:
        self._released.set()


@pytest.fixture
def socket_dir() -> Iterator[pathlib.Path]:
    # Not pytest's tmp_path: sun_path is 108 bytes and pytest's is longer.
    with tempfile.TemporaryDirectory(prefix='pl-') as directory:
        yield pathlib.Path(directory)


@pytest.fixture
def held() -> _HeldPoint:
    return _HeldPoint()


@pytest.fixture
def threads(held: _HeldPoint) -> Iterator[futures.ThreadPoolExecutor]:
    with futures.ThreadPoolExecutor(max_workers=2) as pool:
        yield pool
        # A test that failed part-way leaves no thread waiting at the point.
        held.release()


def _listening(path: str | os.PathLike[str]) -> bool:
    """Whether a dial of the socket at ``path`` is taken."""
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(_DEADLINE)
        try:
            probe.connect(os.fspath(path))
        except (FileNotFoundError, ConnectionRefusedError):
            return False
    return True


# --------------------------------------------------------------------------- #
# GrpcHatch                                                                    #
# --------------------------------------------------------------------------- #
def _echo(request: bytes, _context: grpc.ServicerContext) -> bytes:
    return request


def _add_echo(handler: grpc.GenericRpcHandler, server: grpc.Server) -> None:
    server.add_generic_rpc_handlers((handler,))


@pytest.fixture
def echo_hatch(socket_dir: pathlib.Path, held: _HeldPoint) -> Iterator[grpc_hatch.GrpcHatch]:
    """A gRPC hatch at ``hatch.sock`` in ``socket_dir`` that echoes, closed after the test whatever it did."""
    hatch = grpc_hatch.GrpcHatch(allowlist={_ALLOWED}, socket_path=socket_dir / 'hatch.sock')
    echo = grpc.method_handlers_generic_handler(
        'svc.Echo',
        {'Allowed': grpc.unary_unary_rpc_method_handler(_echo, request_deserializer=bytes, response_serializer=bytes)},
    )
    hatch.add_servicer(_add_echo, echo)
    yield hatch
    held.release()
    hatch.close()


def _hold_where_the_server_starts(
    hatch: grpc_hatch.GrpcHatch, held: _HeldPoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold each ``start`` of the hatch once it has decided to start the gRPC server, before the server serves."""
    server = hatch._server
    assert server is not None
    start_server = server.start

    def start() -> None:
        held.hold()
        start_server()

    monkeypatch.setattr(server, 'start', start)


def _hold_where_the_server_stops(
    hatch: grpc_hatch.GrpcHatch, held: _HeldPoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold a ``close`` of the hatch once it has decided to stop the gRPC server, before the server stops."""
    server = hatch._server
    assert server is not None
    stop_server = server.stop

    def stop(grace: float | None) -> threading.Event:
        held.hold()
        return stop_server(grace)

    monkeypatch.setattr(server, 'stop', stop)


def _second_name(hatch: grpc_hatch.GrpcHatch) -> str:
    """Another name for the hatch's socket, which outlasts the hatch's own as a guest's bind mount of it does.

    ``close`` removes the hatch's path, so a dial of that path says nothing about a server left behind it.
    """
    alias = f'{hatch.socket_path}.guest'
    os.link(hatch.socket_path, alias)
    return alias


def _echoed(hatch: grpc_hatch.GrpcHatch, payload: bytes) -> bytes:
    with grpc.insecure_channel(f'unix:{hatch.socket_path}') as channel:
        call = channel.unary_unary(_ALLOWED, request_serializer=bytes, response_deserializer=bytes)
        return call(payload, timeout=_DEADLINE)


@pytest.mark.usefixtures('echo_hatch')
def test_a_grpc_hatch_binds_no_socket_before_its_first_start(socket_dir: pathlib.Path):
    assert list(socket_dir.iterdir()) == []


def test_a_grpc_hatch_that_was_closed_before_any_start_refuses_to_start(
    socket_dir: pathlib.Path, echo_hatch: grpc_hatch.GrpcHatch
):
    echo_hatch.close()
    with pytest.raises(RuntimeError, match=_CLOSED):
        echo_hatch.start()
    assert list(socket_dir.iterdir()) == []


def test_a_grpc_hatch_that_was_closed_after_serving_refuses_a_launch_s_context(
    socket_dir: pathlib.Path, echo_hatch: grpc_hatch.GrpcHatch
):
    echo_hatch.start()
    echo_hatch.close()
    with pytest.raises(RuntimeError, match=_CLOSED), echo_hatch.accepting():
        pass
    assert list(socket_dir.iterdir()) == []


def test_a_closed_grpc_hatch_refuses_a_servicer(echo_hatch: grpc_hatch.GrpcHatch):
    echo_hatch.close()
    with pytest.raises(RuntimeError, match=_CLOSED):
        echo_hatch.add_servicer(_add_echo, grpc.method_handlers_generic_handler('svc.Other', {}))


def test_no_server_listens_once_the_close_of_a_serving_grpc_hatch_has_returned(echo_hatch: grpc_hatch.GrpcHatch):
    echo_hatch.start()
    as_a_guest_holds_it = _second_name(echo_hatch)
    echo_hatch.close()
    assert not _listening(as_a_guest_holds_it)


def test_closing_a_grpc_hatch_a_second_time_changes_nothing(socket_dir: pathlib.Path, echo_hatch: grpc_hatch.GrpcHatch):
    echo_hatch.start()
    echo_hatch.close()
    echo_hatch.close()
    assert list(socket_dir.iterdir()) == []


def test_a_grpc_hatch_whose_server_does_not_start_is_closed_and_leaves_no_socket_at_its_path(
    socket_dir: pathlib.Path, echo_hatch: grpc_hatch.GrpcHatch, monkeypatch: pytest.MonkeyPatch
):
    def start() -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(echo_hatch._server, 'start', start)
    with pytest.raises(RuntimeError, match='new thread'):
        echo_hatch.start()
    with pytest.raises(RuntimeError, match=_CLOSED):
        echo_hatch.start()
    assert list(socket_dir.iterdir()) == []


def test_a_close_of_a_grpc_hatch_waits_for_a_start_in_flight_and_then_stops_its_server(
    echo_hatch: grpc_hatch.GrpcHatch,
    held: _HeldPoint,
    threads: futures.ThreadPoolExecutor,
    monkeypatch: pytest.MonkeyPatch,
):
    _hold_where_the_server_starts(echo_hatch, held, monkeypatch)
    starting = threads.submit(echo_hatch.start)
    assert held.reached(), 'the start never reached its server'
    as_a_guest_holds_it = _second_name(echo_hatch)

    closing = threads.submit(echo_hatch.close)
    overtook, _ = futures.wait([closing], timeout=_HEAD_START)
    held.release()
    starting.result(_DEADLINE)
    closing.result(_DEADLINE)

    assert not overtook
    assert not _listening(as_a_guest_holds_it)


def test_a_grpc_hatch_refuses_a_start_that_comes_while_it_closes(
    echo_hatch: grpc_hatch.GrpcHatch,
    held: _HeldPoint,
    threads: futures.ThreadPoolExecutor,
    monkeypatch: pytest.MonkeyPatch,
):
    echo_hatch.start()
    _hold_where_the_server_stops(echo_hatch, held, monkeypatch)
    closing = threads.submit(echo_hatch.close)
    assert held.reached(), 'the close never reached its server'

    with pytest.raises(RuntimeError, match=_CLOSED):
        echo_hatch.start()

    held.release()
    closing.result(_DEADLINE)


def test_a_second_close_of_a_grpc_hatch_waits_until_the_first_has_stopped_the_server(
    echo_hatch: grpc_hatch.GrpcHatch,
    held: _HeldPoint,
    threads: futures.ThreadPoolExecutor,
    monkeypatch: pytest.MonkeyPatch,
):
    echo_hatch.start()
    as_a_guest_holds_it = _second_name(echo_hatch)
    _hold_where_the_server_stops(echo_hatch, held, monkeypatch)
    first = threads.submit(echo_hatch.close)
    assert held.reached(), 'the close never reached its server'

    second = threads.submit(echo_hatch.close)
    overtook, _ = futures.wait([second], timeout=_HEAD_START)
    held.release()
    first.result(_DEADLINE)
    second.result(_DEADLINE)

    assert not overtook
    assert not _listening(as_a_guest_holds_it)


def test_a_second_start_of_a_grpc_hatch_waits_for_the_first_and_finds_it_serving(
    echo_hatch: grpc_hatch.GrpcHatch,
    held: _HeldPoint,
    threads: futures.ThreadPoolExecutor,
    monkeypatch: pytest.MonkeyPatch,
):
    _hold_where_the_server_starts(echo_hatch, held, monkeypatch)
    first = threads.submit(echo_hatch.start)
    assert held.reached(), 'the start never reached its server'

    second = threads.submit(echo_hatch.start)
    started_its_own = held.reached(within=_HEAD_START)
    held.release()
    first.result(_DEADLINE)
    second.result(_DEADLINE)

    assert not started_its_own
    assert _echoed(echo_hatch, b'hi') == b'hi'


# --------------------------------------------------------------------------- #
# StreamHatch                                                                  #
# --------------------------------------------------------------------------- #
@pytest.fixture
def cat_hatch(socket_dir: pathlib.Path, held: _HeldPoint) -> Iterator[stream.StreamHatch]:
    """A stream hatch at ``hatch.sock`` in ``socket_dir`` that runs ``cat``, closed after the test whatever it did."""
    hatch = stream.StreamHatch(
        stream.splice_subprocess(['cat']), name='race', socket_path=socket_dir / 'hatch.sock', grace=0.5
    )
    yield hatch
    held.release()
    hatch.close()


def _hold_before_the_bind(hatch: stream.StreamHatch, held: _HeldPoint, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hold each ``start`` of the hatch once it has decided to bind its socket, before it binds."""
    clear_stale_socket = hatch._clear_stale_socket

    def clear() -> None:
        held.hold()
        clear_stale_socket()

    monkeypatch.setattr(hatch, '_clear_stale_socket', clear)


def _spliced(hatch: stream.StreamHatch, payload: bytes) -> bytes:
    """What a guest reads back from the hatch's command, ``cat``, after it has sent ``payload``."""
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(_DEADLINE)
        conn.connect(hatch.socket_path)
        conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)
        return conn.recv(len(payload) + 1)


def _hold_where_the_pool_shuts_down(
    hatch: stream.StreamHatch, held: _HeldPoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold a ``close`` of the hatch once it has closed the listener, before the socket file is removed."""
    shut_down = hatch._pool.shutdown

    def shutdown(*, wait: bool = True) -> None:
        held.hold()
        shut_down(wait=wait)

    monkeypatch.setattr(hatch._pool, 'shutdown', shutdown)


def test_a_close_of_a_stream_hatch_waits_for_a_start_in_flight_and_then_closes_its_listener(
    cat_hatch: stream.StreamHatch,
    held: _HeldPoint,
    threads: futures.ThreadPoolExecutor,
    monkeypatch: pytest.MonkeyPatch,
):
    _hold_before_the_bind(cat_hatch, held, monkeypatch)
    starting = threads.submit(cat_hatch.start)
    assert held.reached(), 'the start never reached its bind'

    closing = threads.submit(cat_hatch.close)
    overtook, _ = futures.wait([closing], timeout=_HEAD_START)
    held.release()
    starting.result(_DEADLINE)
    closing.result(_DEADLINE)

    assert not overtook
    assert not _listening(cat_hatch.socket_path)


def test_a_second_close_of_a_stream_hatch_waits_until_the_first_has_removed_the_socket(
    socket_dir: pathlib.Path,
    cat_hatch: stream.StreamHatch,
    held: _HeldPoint,
    threads: futures.ThreadPoolExecutor,
    monkeypatch: pytest.MonkeyPatch,
):
    cat_hatch.start()
    _hold_where_the_pool_shuts_down(cat_hatch, held, monkeypatch)
    first = threads.submit(cat_hatch.close)
    assert held.reached(), 'the close never reached its pool'

    second = threads.submit(cat_hatch.close)
    overtook, _ = futures.wait([second], timeout=_HEAD_START)
    held.release()
    first.result(_DEADLINE)
    second.result(_DEADLINE)

    assert not overtook
    assert list(socket_dir.iterdir()) == []


def test_a_second_start_of_a_stream_hatch_waits_for_the_first_and_finds_it_serving(
    cat_hatch: stream.StreamHatch,
    held: _HeldPoint,
    threads: futures.ThreadPoolExecutor,
    monkeypatch: pytest.MonkeyPatch,
):
    _hold_before_the_bind(cat_hatch, held, monkeypatch)
    first = threads.submit(cat_hatch.start)
    assert held.reached(), 'the start never reached its bind'

    second = threads.submit(cat_hatch.start)
    bound_its_own = held.reached(within=_HEAD_START)
    held.release()
    first.result(_DEADLINE)
    second.result(_DEADLINE)

    assert not bound_its_own
    assert _spliced(cat_hatch, b'hi\n') == b'hi\n'


def _failing_listen(_self: socket.socket, _backlog: int = 0) -> None:
    raise OSError(errno.ENOBUFS, 'No buffer space available')


def test_a_stream_hatch_whose_start_fails_after_the_bind_leaves_no_socket_at_its_path(
    socket_dir: pathlib.Path, cat_hatch: stream.StreamHatch, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(socket.socket, 'listen', _failing_listen)
    with pytest.raises(OSError, match='No buffer space'):
        cat_hatch.start()
    assert list(socket_dir.iterdir()) == []


def test_a_stream_hatch_starts_after_a_start_that_failed(
    cat_hatch: stream.StreamHatch, monkeypatch: pytest.MonkeyPatch
):
    with monkeypatch.context() as failing:
        failing.setattr(socket.socket, 'listen', _failing_listen)
        with pytest.raises(OSError, match='No buffer space'):
            cat_hatch.start()

    cat_hatch.start()

    assert _spliced(cat_hatch, b'hi\n') == b'hi\n'
