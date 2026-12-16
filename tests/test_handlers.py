"""The handoff to a service without a sandbox: validation, and what a `Receiver` accepts on its control socket."""

from __future__ import annotations

import array
import asyncio
import contextlib
import pathlib
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Generator

import pytest

from postern import Sandbox, SandboxProfile, handlers
from postern.handlers import Handoff, HandoffError, Receiver, handing, to_service
from postern.tcp import TcpSocketHatch

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='control sockets are Linux AF_UNIX SOCK_SEQPACKET')


@pytest.mark.parametrize('port', [0, 65536, -1])
def test_a_port_out_of_range_is_refused(port):
    with pytest.raises(ValueError, match='1 to 65535'):
        TcpSocketHatch(port, to_service('/x.sock'))


@pytest.mark.parametrize('port', [True, '8080', 80.0])
def test_a_port_that_is_not_an_int_is_refused(port):
    with pytest.raises(TypeError):
        TcpSocketHatch(port, to_service('/x.sock'))


@pytest.mark.parametrize('handler', ['/x.sock', pathlib.Path('/x.sock'), None])
def test_a_handler_that_is_not_callable_is_refused_and_pointed_at_to_service(handler):
    with pytest.raises(TypeError, match=r'pass postern\.handlers\.to_service\(path\)'):
        TcpSocketHatch(8080, handler)


def test_a_sandbox_takes_only_hatches():
    with pytest.raises(TypeError, match='a GrpcHatch, a UnixSocketHatch or a TcpSocketHatch'):
        Sandbox(hatch=[(8080, '/x.sock')])  # pyright: ignore[reportArgumentType]


@contextlib.contextmanager
def _launch(
    receiver: Receiver, listener: socket.socket, token: bytes = b'', *, name: str | None = None
) -> Generator[None, None, None]:
    """One launch's handoff of ``listener`` to the service at ``receiver``, which ends when the block is left."""
    port = None if name is not None else 8080
    with handing(to_service(receiver.path, timeout=5), listener, token, name=name, guest_port=port):
        yield


def test_a_handoff_delivers_the_listener_and_ends_at_the_launch_end(tmp_path: pathlib.Path):
    with Receiver(tmp_path / 'h.sock') as receiver:
        listener = socket.create_server(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        with _launch(receiver, listener):
            assert listener.fileno() == -1, 'the controller keeps no listener once the service has it'
            handoff = receiver.receive()
            assert (handoff.guest_port, handoff.name) == (8080, None)
            with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                accepted = handoff.accept()
                assert accepted is not None
                with accepted:
                    client.sendall(b'x')
                    assert accepted.recv(1) == b'x'
        with handoff:
            assert handoff.accept() is None


def test_a_service_sees_the_launch_end_though_a_forked_child_of_the_controller_holds_its_control_connection(
    tmp_path: pathlib.Path,
):
    src = str(pathlib.Path(__file__).resolve().parent.parent / 'src')
    script = (
        f'import sys; sys.path.insert(0, {src!r})\n'
        'import os, select, socket\n'
        'from postern.handlers import Receiver, handing, to_service\n'
        f'with Receiver({str(tmp_path / "h.sock")!r}) as receiver:\n'
        '    listener = socket.create_server(("127.0.0.1", 0))\n'
        '    launch = handing(to_service(receiver.path, timeout=5), listener, guest_port=8080)\n'
        '    launch.__enter__()\n'
        '    with receiver.receive() as handoff:\n'
        '        waiting, done = os.pipe()\n'
        '        child = os.fork()\n'
        '        if child == 0:\n'
        '            os.close(done)\n'
        '            os.read(waiting, 1)  # holds what it inherited until the service has looked\n'
        '            os._exit(0)\n'
        '        os.close(waiting)\n'
        '        launch.__exit__(None, None, None)\n'
        '        ended = select.select([handoff.control], [], [], 2.0)[0]\n'
        '        print(bool(ended) and handoff.accept() is None)\n'
        '        os.close(done)\n'
        '        os.waitpid(child, 0)\n'
    )
    out = subprocess.run(
        [sys.executable, '-W', 'ignore::DeprecationWarning', '-c', script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == 'True', 'the service was not told the launch had ended'


def test_a_handoff_for_a_unix_socket_hatch_carries_its_name_and_a_unix_listener(tmp_path: pathlib.Path):
    with Receiver(tmp_path / 'h.sock') as receiver:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(tmp_path / 'repo.sock'))
        listener.listen()
        with _launch(receiver, listener, b'launch-17', name='repo'), receiver.receive() as handoff:
            assert (handoff.name, handoff.guest_port, handoff.token) == ('repo', None, b'launch-17')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(tmp_path / 'repo.sock'))
                accepted = handoff.accept()
                assert accepted is not None
                with accepted:
                    client.sendall(b'x')
                    assert accepted.recv(1) == b'x'


def _message(port: int, token: bytes = b'', *, length: int | None = None, kind: int = 1, name: bytes = b'') -> bytes:
    """A handoff message as postern frames it, with its stated token length and its kind open to corruption."""
    stated = len(token) if length is None else length
    header = bytes([kind]) + port.to_bytes(2, 'big') + len(name).to_bytes(2, 'big') + stated.to_bytes(2, 'big')
    return header + name + token


@pytest.mark.parametrize(
    ('message', 'with_listener'),
    [
        (_message(8080), False),
        (b'', True),
        (_message(0), True),
        (_message(8080)[:3], True),
        (_message(8080, b'abc', length=2), True),
        (_message(8080, b'abc', length=4), True),
        (_message(8080, bytes(257)), True),
        (_message(8080, kind=3), True),
        (_message(8080, name=b'repo'), True),
        (_message(8080, kind=2, name=b'repo'), True),
        (_message(0, kind=2), True),
        (_message(0, kind=2, name=b'rep\xff'), True),
    ],
    ids=[
        'no-descriptor',
        'empty',
        'port-zero',
        'cut-header',
        'token-longer-than-stated',
        'token-shorter-than-stated',
        'token-past-the-longest',
        'unknown-kind',
        'tcp-with-a-name',
        'unix-with-a-port',
        'unix-with-no-name',
        'unix-name-not-ascii',
    ],
)
def test_a_malformed_handoff_is_refused(tmp_path: pathlib.Path, message: bytes, with_listener: bool):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        socket.create_server(('127.0.0.1', 0)) as listener,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control,
    ):
        control.connect(receiver.path)
        fds = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [listener.fileno()]))]
        control.sendmsg([message], fds if with_listener else [])
        with pytest.raises(HandoffError, match='malformed handoff'):
            receiver.receive()


def test_a_handoff_of_something_other_than_a_listener_is_refused(tmp_path: pathlib.Path):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        _launch(receiver, socket.socket()),
        pytest.raises(HandoffError, match='listening TCP socket'),
    ):
        receiver.receive()


def test_closing_the_receiver_removes_its_socket(tmp_path: pathlib.Path):
    path = tmp_path / 'h.sock'
    Receiver(path).close()
    assert not path.exists()


def test_closing_a_receiver_whose_socket_file_is_already_gone_still_closes_its_socket(tmp_path: pathlib.Path):
    path = tmp_path / 'h.sock'
    receiver = Receiver(path)
    path.unlink()
    receiver.close()
    assert receiver._socket.fileno() == -1


def _receive_in_a_thread(receiver: Receiver) -> tuple[threading.Thread, list[BaseException]]:
    raised: list[BaseException] = []

    def receive() -> None:
        try:
            receiver.receive()
        except BaseException as exc:  # noqa: BLE001 — the test asserts on what was raised
            raised.append(exc)

    waiter = threading.Thread(target=receive)
    waiter.start()
    return waiter, raised


def test_closing_a_receiver_ends_a_receive_waiting_on_it(tmp_path: pathlib.Path):
    with Receiver(tmp_path / 'h.sock') as receiver:
        waiter, raised = _receive_in_a_thread(receiver)
        time.sleep(0.2)
        receiver.close()
        waiter.join(5)
        assert not waiter.is_alive()
        assert [type(exc) for exc in raised] == [OSError]


def test_a_receiver_closed_as_a_handoff_is_taken_raises_and_keeps_no_listener(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
):
    take = handlers._take

    def take_then_close(control: socket.socket) -> Handoff:
        handoff = take(control)
        receiver.close()
        return handoff

    monkeypatch.setattr(handlers, '_take', take_then_close)
    with Receiver(tmp_path / 'h.sock') as receiver:
        listener = socket.create_server(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        with _launch(receiver, listener):
            with pytest.raises(OSError, match='the receiver was closed'):
                receiver.receive()
            with pytest.raises(ConnectionRefusedError):
                socket.create_connection(('127.0.0.1', port), timeout=5)


def test_closing_a_receiver_ends_a_receive_waiting_on_a_silent_connection(tmp_path: pathlib.Path):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as silent,
    ):
        silent.connect(receiver.path)
        waiter, raised = _receive_in_a_thread(receiver)
        time.sleep(0.2)
        receiver.close()
        waiter.join(2)  # well inside the 10 s a silent connection is otherwise given
        assert not waiter.is_alive()
        assert [type(exc) for exc in raised] == [OSError]


def test_a_handoff_from_a_peer_that_half_closes_is_taken_and_ends_at_the_half_close(tmp_path: pathlib.Path):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        socket.create_server(('127.0.0.1', 0)) as listener,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control,
    ):
        control.connect(receiver.path)
        fds = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [listener.fileno()]))]
        control.sendmsg([_message(8080, b'launch-17')], fds)
        control.shutdown(socket.SHUT_WR)
        with receiver.receive() as handoff:
            assert handoff.token == b'launch-17'
            assert handoff.accept() is None


@pytest.mark.parametrize('extra', [b'more', b''], ids=['bytes', 'empty-message'])
def test_a_handoff_with_a_message_past_its_frame_is_refused(tmp_path: pathlib.Path, extra: bytes):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        socket.create_server(('127.0.0.1', 0)) as listener,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control,
    ):
        control.connect(receiver.path)
        fds = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [listener.fileno()]))]
        control.sendmsg([_message(8080)], fds)
        control.send(extra)
        with pytest.raises(HandoffError, match='malformed handoff'):
            receiver.receive()


@pytest.mark.parametrize('name', [None, 'repo'], ids=['unix-listener-for-a-tcp-hatch', 'tcp-listener-for-a-unix-hatch'])
def test_a_handoff_of_a_listener_of_the_other_kind_is_refused(tmp_path: pathlib.Path, name: str | None):
    if name is None:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(tmp_path / 'other.sock'))
        listener.listen()
    else:
        listener = socket.create_server(('127.0.0.1', 0))
    kind = 'TCP' if name is None else 'Unix'
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        _launch(receiver, listener, name=name),
        pytest.raises(HandoffError, match=f'listening {kind} socket'),
    ):
        receiver.receive()


def test_a_silent_control_connection_times_out(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(handlers, '_HANDOFF_TIMEOUT_S', 0.2)
    with Receiver(tmp_path / 'h.sock') as receiver, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control:
        control.connect(receiver.path)
        with pytest.raises(HandoffError, match='timed out'):
            receiver.receive()


def test_a_receiver_serves_on_after_refusing_a_connection(tmp_path: pathlib.Path):
    with Receiver(tmp_path / 'h.sock') as receiver:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as bad:
            bad.connect(receiver.path)
            bad.sendall(b'junk')
            with pytest.raises(HandoffError):
                receiver.receive()
        with _launch(receiver, socket.create_server(('127.0.0.1', 0))), receiver.receive() as handoff:
            assert handoff.guest_port == 8080


def test_the_control_socket_admits_only_its_owner_by_default(tmp_path: pathlib.Path):
    with Receiver(tmp_path / 'h.sock'):
        assert stat.S_IMODE((tmp_path / 'h.sock').stat().st_mode) == 0o600
    with Receiver(tmp_path / 'w.sock', mode=0o660):
        assert stat.S_IMODE((tmp_path / 'w.sock').stat().st_mode) == 0o660


def test_an_empty_message_during_a_launch_is_not_its_end(tmp_path: pathlib.Path):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        socket.create_server(('127.0.0.1', 0)) as listener,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control,
    ):
        control.connect(receiver.path)
        fds = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [listener.fileno()]))]
        control.sendmsg([_message(8080)], fds)
        with receiver.receive() as handoff:
            control.send(b'')
            with pytest.raises(ValueError, match='unexpected message'):
                handoff.accept()


def test_closing_a_handoff_ends_an_accept_waiting_on_it(tmp_path: pathlib.Path):
    with Receiver(tmp_path / 'h.sock') as receiver, _launch(receiver, socket.create_server(('127.0.0.1', 0))):
        handoff = receiver.receive()
        result: list[object] = []
        waiter = threading.Thread(target=lambda: result.append(handoff.accept()))
        waiter.start()
        time.sleep(0.2)
        handoff.close()
        waiter.join(5)
        assert not waiter.is_alive()
        assert result == [None]


def test_accept_connections_yields_each_until_the_launch_ends_and_then_closes_the_handoff(tmp_path: pathlib.Path):
    served: list[bytes] = []

    def serve(handoff: Handoff) -> None:
        with handoff.accept_connections() as connection_queue:
            for conn in connection_queue:
                with conn:
                    served.append(conn.recv(1))
                    conn.sendall(b'.')

    with Receiver(tmp_path / 'h.sock') as receiver:
        listener = socket.create_server(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        with _launch(receiver, listener):
            handoff = receiver.receive()
            serving = threading.Thread(target=serve, args=(handoff,))
            serving.start()
            for byte in (b'a', b'b'):
                with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                    client.sendall(byte)
                    assert client.recv(1) == b'.'
            assert serving.is_alive(), 'the launch has not ended'
        serving.join(5)
        assert not serving.is_alive()
        assert served == [b'a', b'b']
        assert handoff.listener.fileno() == -1


def test_leaving_accept_connections_on_an_exception_closes_the_handoff(tmp_path: pathlib.Path):
    with Receiver(tmp_path / 'h.sock') as receiver, _launch(receiver, socket.create_server(('127.0.0.1', 0))):
        handoff = receiver.receive()
        with pytest.raises(RuntimeError, match='serving failed'), handoff.accept_connections() as connection_queue:
            raise RuntimeError('serving failed')
        assert handoff.listener.fileno() == -1
        assert list(connection_queue) == []


async def _serve_in_a_loop(
    handoff: Handoff, handle: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]
) -> None:
    # The event-loop pattern the README shows: the listener into asyncio's server,
    # the control connection's hang-up as the launch's end.
    loop = asyncio.get_running_loop()
    ended = loop.create_future()
    loop.add_reader(handoff.control, lambda: ended.done() or ended.set_result(None))
    server = await asyncio.start_server(handle, sock=handoff.listener)
    try:
        await ended
    finally:
        loop.remove_reader(handoff.control)
        server.close()
        await server.wait_closed()
        handoff.close()


def test_a_handoff_serves_from_an_event_loop(tmp_path: pathlib.Path):
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b'echo:' + await reader.read(64))
        await writer.drain()
        writer.close()

    async def main() -> bytes:
        with Receiver(tmp_path / 'h.sock') as receiver:
            listener = socket.create_server(('127.0.0.1', 0))
            port = listener.getsockname()[1]
            with _launch(receiver, listener):
                handoff = await asyncio.to_thread(receiver.receive)
                serving = asyncio.create_task(_serve_in_a_loop(handoff, echo))
                reader, writer = await asyncio.open_connection('127.0.0.1', port)
                writer.write(b'hi')
                writer.write_eof()
                reply = await reader.read()
                writer.close()
            await asyncio.wait_for(serving, 5)  # the launch has ended
            return reply

    assert asyncio.run(main()) == b'echo:hi'


@pytest.mark.parametrize('token', [b'', b'launch-17', bytes(range(256))], ids=['none', 'text', 'longest-binary'])
def test_a_handoff_carries_the_token_it_was_sent_with(tmp_path: pathlib.Path, token: bytes):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        _launch(receiver, socket.create_server(('127.0.0.1', 0)), token),
        receiver.receive() as handoff,
    ):
        assert handoff.token == token
        assert handoff.guest_port == 8080


@pytest.mark.parametrize('with_a_hatch', [True, False], ids=['hatch', 'no-hatch'])
@pytest.mark.parametrize(
    ('token', 'error'),
    [('launch-17', TypeError), (bytearray(b'launch-17'), TypeError), (bytes(257), ValueError)],
    ids=['str', 'bytearray', 'too-long'],
)
def test_a_launch_refuses_a_bad_token_before_it_starts(
    tmp_path: pathlib.Path, token: object, error: type[Exception], with_a_hatch: bool
):
    hatches = [TcpSocketHatch(8080, to_service(tmp_path / 'never-bound.sock'))] if with_a_hatch else []
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox, pytest.raises(error, match='launch token'):
        sandbox.start(['true'], launch_token=token)  # pyright: ignore[reportArgumentType]


@pytest.mark.parametrize(
    ('token', 'error'), [('launch-17', TypeError), (bytes(70000), ValueError)], ids=['str', 'huge']
)
def test_a_handoff_with_a_bad_token_calls_no_handler_and_closes_the_listener(token: object, error: type[Exception]):
    listener = socket.create_server(('127.0.0.1', 0))
    called: list[Handoff] = []
    with pytest.raises(error, match='launch token'), handing(called.append, listener, token, guest_port=8080):  # pyright: ignore[reportArgumentType]
        pytest.fail('handed off with a bad token')
    assert called == []
    assert listener.fileno() == -1


def test_a_handoff_split_over_two_messages_is_refused(tmp_path: pathlib.Path):
    frame = _message(8080, b'launch-17')
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        socket.create_server(('127.0.0.1', 0)) as listener,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control,
    ):
        control.connect(receiver.path)
        control.sendmsg([frame[:2]], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [listener.fileno()]))])
        control.sendall(frame[2:])
        with pytest.raises(HandoffError, match='malformed handoff'):
            receiver.receive()


def test_a_stream_connection_cannot_reach_the_control_socket(tmp_path: pathlib.Path):
    with (
        Receiver(tmp_path / 'h.sock') as receiver,
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream,
        pytest.raises(OSError, match='Protocol wrong type'),
    ):
        stream.connect(receiver.path)


@pytest.mark.parametrize(
    ('token', 'error'), [('launch-17', TypeError), (bytes(257), ValueError)], ids=['str', 'too-long']
)
def test_a_handoff_refuses_a_bad_token(token: object, error: type[Exception]):
    with socket.socket() as listener, socket.socket() as control, pytest.raises(error, match='launch token'):
        Handoff(listener, control, token, guest_port=8080)  # pyright: ignore[reportArgumentType]


@pytest.mark.parametrize('hatch', [{}, {'name': 'repo', 'guest_port': 8080}], ids=['neither', 'both'])
def test_a_handoff_is_for_one_hatch(hatch: dict[str, str | int]):
    with socket.socket() as listener, socket.socket() as control, pytest.raises(ValueError, match='give one of them'):
        Handoff(listener, control, **hatch)  # pyright: ignore[reportArgumentType]
