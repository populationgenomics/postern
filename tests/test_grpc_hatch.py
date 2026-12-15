"""The gRPC hatch without a sandbox: the allowlist as the capability gate, and one server per launch.

Uses raw generic handlers (no generated stubs) so it runs anywhere grpcio is
installed; no bubblewrap needed (this exercises the hatch's server, not the sandbox).
"""

import contextlib
import logging
import os
import shutil
import socket
import tempfile
import threading
import time

import grpc
import pytest

import postern.grpc
from postern.grpc import GrpcHatch

_ALLOWED = '/svc.Echo/Allowed'
_DENIED = '/svc.Echo/Denied'


def _register(servicer, server):
    """Stands in for a generated ``add_<Service>Servicer_to_server``: ``servicer`` is the method itself."""
    handler = grpc.method_handlers_generic_handler(
        'svc.Echo',
        {
            'Allowed': grpc.unary_unary_rpc_method_handler(
                servicer, request_deserializer=bytes, response_serializer=bytes
            )
        },
    )
    server.add_generic_rpc_handlers((handler,))


def _echo(request, _context):
    return request


def _call(path, method, payload):
    with grpc.insecure_channel(f'unix:{path}') as channel:
        stub = channel.unary_unary(method, request_serializer=bytes, response_deserializer=bytes)
        return stub(payload, timeout=15)


def _calling(path):
    """A thread calling the allowed method, whose call may be aborted under it."""

    def call():
        with contextlib.suppress(grpc.RpcError):
            _call(path, _ALLOWED, b'')

    return threading.Thread(target=call)


@pytest.fixture
def launch_dir():
    """A short directory for sockets, as a launch's is: pytest's tmp_path can outgrow a ``sockaddr_un``."""
    directory = tempfile.mkdtemp(prefix='postern-')
    yield directory
    shutil.rmtree(directory)


def test_allowlisted_method_passes(launch_dir):
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    path = os.path.join(launch_dir, 'hatch.sock')
    with hatch.serving(path, b''):
        assert _call(path, _ALLOWED, b'hi') == b'hi'


def test_unlisted_method_is_permission_denied(launch_dir):
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    path = os.path.join(launch_dir, 'hatch.sock')
    with hatch.serving(path, b''), pytest.raises(grpc.RpcError) as exc:
        _call(path, _DENIED, b'x')
    assert exc.value.code() == grpc.StatusCode.PERMISSION_DENIED


def test_a_factory_makes_each_launch_a_servicer_from_its_token(launch_dir):
    made = []

    def factory(launch_token):
        made.append(launch_token)
        return lambda _request, _context: launch_token

    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer_factory(_register, factory)
    one, two = os.path.join(launch_dir, 'one.sock'), os.path.join(launch_dir, 'two.sock')
    # Two launches at once, as two sandboxes sharing the hatch would serve them.
    with hatch.serving(one, b'launch-1'), hatch.serving(two, b'launch-2'):
        assert _call(one, _ALLOWED, b'') == b'launch-1'
        assert _call(two, _ALLOWED, b'') == b'launch-2'
    assert made == [b'launch-1', b'launch-2']


def test_one_launch_ending_leaves_another_served(launch_dir):
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    one, two = os.path.join(launch_dir, 'one.sock'), os.path.join(launch_dir, 'two.sock')
    with hatch.serving(one, b''):
        with hatch.serving(two, b''):
            assert _call(two, _ALLOWED, b'two') == b'two'
        assert _call(one, _ALLOWED, b'one') == b'one'


def test_the_listener_is_down_and_its_socket_gone_once_serving_ends(launch_dir):
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    path = os.path.join(launch_dir, 'hatch.sock')
    # A second name for the socket, as the guest's bind mount is: it outlives the unlink, so only a listener that
    # is down refuses a connection made through it.
    held = os.path.join(launch_dir, 'held.sock')
    with hatch.serving(path, b''):
        os.link(path, held)
        with socket.socket(socket.AF_UNIX) as probe:
            probe.connect(held)
    assert os.listdir(launch_dir) == ['held.sock']
    with socket.socket(socket.AF_UNIX) as probe, pytest.raises(ConnectionRefusedError):
        probe.connect(held)


def test_a_factory_that_raises_fails_the_launch_unchanged_and_leaves_no_socket(launch_dir, caplog):
    class RefusedError(Exception):
        pass

    def factory(_launch_token):
        raise RefusedError('no servicer for this launch')

    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    hatch.add_servicer_factory(_register, factory)
    with (
        caplog.at_level(logging.INFO, logger='postern.grpc'),
        pytest.raises(RefusedError, match='no servicer for this launch'),
        hatch.serving(os.path.join(launch_dir, 'hatch.sock'), b''),
    ):
        pytest.fail('served a launch whose factory raised')
    assert os.listdir(launch_dir) == []
    assert caplog.records == [], 'a hatch that never served logs neither a start nor a stop'


def test_a_server_that_cannot_start_after_binding_leaves_no_socket(launch_dir, monkeypatch):
    def cannot_start(_server):
        raise RuntimeError('cannot start')

    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    # grpc binds in add_insecure_port, before start, and a server stopped unstarted leaves the file.
    monkeypatch.setattr('grpc._server._Server.start', cannot_start)
    with pytest.raises(RuntimeError, match='cannot start'), hatch.serving(os.path.join(launch_dir, 'hatch.sock'), b''):
        pytest.fail('served a launch whose server did not start')
    assert os.listdir(launch_dir) == []


def test_a_server_that_does_not_stop_is_warned_of_and_does_not_hold_the_launch(launch_dir, monkeypatch, caplog):
    class _Wedged:
        def add_insecure_port(self, address):
            return len(address)

        def start(self):
            pass

        def stop(self, _grace):
            return threading.Event()  # never set

    monkeypatch.setattr(postern.grpc.grpc, 'server', lambda _pool, interceptors: _Wedged() if interceptors else None)
    monkeypatch.setattr(postern.grpc, '_STOP_TIMEOUT', 0.01)
    path = os.path.join(launch_dir, 'hatch.sock')
    with caplog.at_level(logging.INFO, logger='postern.grpc'), GrpcHatch(allowlist=set()).serving(path, b''):
        pass
    assert [(r.levelno, r.getMessage()) for r in caplog.records] == [
        (logging.INFO, f'grpc hatch serving at {path}'),
        (logging.WARNING, f'grpc hatch at {path} had not stopped after 0.01 s'),
    ]


@pytest.mark.parametrize(
    ('max_workers', 'error'),
    [(0, ValueError), (-1, ValueError), (1.5, TypeError), (True, TypeError), (None, TypeError)],
)
def test_a_pool_size_no_pool_can_have_is_refused_when_the_hatch_is_built(max_workers, error):
    with pytest.raises(error, match=r'GrpcHatch\.max_workers must be'):
        GrpcHatch(allowlist=set(), max_workers=max_workers)


def test_ending_a_launch_waits_for_a_servicer_method_still_running(launch_dir):
    entered, finished = threading.Event(), threading.Event()

    def slow(request, _context):
        entered.set()
        time.sleep(0.3)
        finished.set()
        return request

    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, slow)
    path = os.path.join(launch_dir, 'hatch.sock')
    caller = _calling(path)
    with hatch.serving(path, b''):
        caller.start()
        assert entered.wait(15)
    assert finished.is_set(), 'the launch ended with its servicer method still running'
    caller.join()


def test_a_servicer_method_that_outlives_the_wait_is_warned_of_and_left_running(launch_dir, monkeypatch, caplog):
    entered, release = threading.Event(), threading.Event()

    def stuck(request, _context):
        entered.set()
        release.wait(30)
        return request

    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, stuck)
    monkeypatch.setattr(postern.grpc, '_STOP_TIMEOUT', 0.2)
    path = os.path.join(launch_dir, 'hatch.sock')
    caller = _calling(path)
    try:
        with caplog.at_level(logging.WARNING, logger='postern.grpc'), hatch.serving(path, b''):
            caller.start()
            assert entered.wait(15)
        assert [r.getMessage() for r in caplog.records] == [
            f'grpc hatch at {path} stopped with 1 servicer method(s) still running after 0.2 s'
        ]
    finally:
        release.set()
        caller.join()


def test_a_servicer_method_that_ends_its_own_launch_does_not_wait_for_itself(launch_dir, caplog):
    launch = contextlib.ExitStack()
    took = []
    closed = threading.Event()

    def closing(request, _context):
        began = time.monotonic()
        try:
            launch.close()
        finally:
            took.append(time.monotonic() - began)
            closed.set()
        return request

    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, closing)
    path = os.path.join(launch_dir, 'hatch.sock')
    caller = _calling(path)
    with caplog.at_level(logging.WARNING, logger='postern.grpc'):
        launch.enter_context(hatch.serving(path, b''))
        try:
            caller.start()
            # The guest's call ends when the server stops, which is before the method has finished closing.
            assert closed.wait(15)
        finally:
            launch.close()
            caller.join()
    assert took[0] < 2
    assert caplog.records == []
