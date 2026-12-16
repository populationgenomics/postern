"""End-to-end: sealed sandbox + gRPC hatch + allowlist, all at once.

Untrusted guest code with no network and no host filesystem, reaching the outside
world only by dialing the bound hatch UDS: an allowlisted method succeeds, a
non-allowlisted one is ``PERMISSION_DENIED``.

Requires Linux + bubblewrap (skipped elsewhere) and grpcio in the guest's
environment. The default profile binds the host ``/usr`` read-only, so grpcio in
the system site-packages is importable by the guest interpreter — no venv or
generated stubs needed. Like ``test_grpc_hatch``, it uses a raw-bytes generic
handler instead of protoc output so it runs anywhere grpcio is installed.
"""

import threading
from concurrent import futures

import grpc
import pytest

from postern import Sandbox, SandboxProfile, available
from postern.grpc import GrpcHatch

pytestmark = pytest.mark.skipif(not available(), reason='requires Linux + bubblewrap')

_ALLOWED = '/svc.Echo/Allowed'

# Prints its outcomes for the host to assert on.
_GUEST = """
import os, grpc

channel = grpc.insecure_channel('unix:' + os.environ['POSTERN_HATCH'])

def call(method, payload):
    stub = channel.unary_unary(method, request_serializer=bytes, response_deserializer=bytes)
    return stub(payload, timeout=15)

print('ALLOWED', call('/svc.Echo/Allowed', b'ping').decode())
try:
    call('/svc.Echo/Denied', b'x')
    print('DENIED reached')
except grpc.RpcError as exc:
    print('DENIED', exc.code().name)
"""


def _echo(request, _context):
    return request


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


def test_guest_reaches_allowlisted_method_and_is_denied_the_rest():
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        result = sandbox.run_python(_GUEST)
    assert result.ok, result.stderr
    assert 'ALLOWED ping' in result.stdout
    assert 'DENIED PERMISSION_DENIED' in result.stdout
    assert 'DENIED reached' not in result.stdout


def test_guest_has_no_network_but_still_reaches_the_hatch():
    # The hatch works over the bound UDS even though the netns has no route out.
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer(_register, _echo)
    code = (
        'import os, socket, grpc\n'
        'try:\n'
        '    socket.create_connection(("1.1.1.1", 443), timeout=3); print("EGRESS")\n'
        'except OSError:\n'
        '    print("no-egress")\n'
        "stub = grpc.insecure_channel('unix:' + os.environ['POSTERN_HATCH'])"
        ".unary_unary('/svc.Echo/Allowed', request_serializer=bytes, response_deserializer=bytes)\n"
        "print('HATCH', stub(b'hi', timeout=15).decode())\n"
    )
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        result = sandbox.run_python(code)
    assert result.ok, result.stderr
    assert 'no-egress' in result.stdout
    assert 'EGRESS' not in result.stdout
    assert 'HATCH hi' in result.stdout


_ASK = (
    'import os, grpc\n'
    "stub = grpc.insecure_channel('unix:' + os.environ['POSTERN_HATCH'])"
    ".unary_unary('/svc.Echo/Allowed', request_serializer=bytes, response_deserializer=bytes)\n"
    "print(stub(b'', timeout=15).decode())\n"
)


def test_each_launch_is_served_by_the_servicer_its_token_made():
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer_factory(_register, lambda launch_token: lambda _request, _context: launch_token)
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        first = sandbox.run_python(_ASK, launch_token=b'launch-1')
        second = sandbox.run_python(_ASK, launch_token=b'launch-2')
    assert first.ok, first.stderr
    assert second.ok, second.stderr
    assert (first.stdout.strip(), second.stdout.strip()) == ('launch-1', 'launch-2')


def test_two_launches_at_once_are_each_served_their_own():
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer_factory(_register, lambda launch_token: lambda _request, _context: launch_token)
    with (
        Sandbox(SandboxProfile(), hatch=hatch) as sandbox,
        sandbox.start_python(_ASK, launch_token=b'launch-1') as one,
        sandbox.start_python(_ASK, launch_token=b'launch-2') as two,
    ):
        first, second = one.communicate(timeout=60), two.communicate(timeout=60)
    assert first.ok, first.stderr
    assert second.ok, second.stderr
    assert (first.stdout.strip(), second.stdout.strip()) == ('launch-1', 'launch-2')


def test_launches_started_from_several_threads_at_once_are_each_served_their_own():
    hatch = GrpcHatch(allowlist={_ALLOWED})
    hatch.add_servicer_factory(_register, lambda launch_token: lambda _request, _context: launch_token)
    tokens = [b'launch-%d' % number for number in range(4)]
    together = threading.Barrier(len(tokens))

    def launch(token):
        together.wait(timeout=30)
        result = sandbox.run_python(_ASK, launch_token=token)
        assert result.ok, result.stderr
        return result.stdout.strip()

    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox, futures.ThreadPoolExecutor(len(tokens)) as pool:
        answers = list(pool.map(launch, tokens))
    assert answers == [token.decode() for token in tokens]
