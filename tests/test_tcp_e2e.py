"""End-to-end: a guest's TCP port, opened from the host and handed to a service.

Requires Linux + bubblewrap (skipped elsewhere). The service here is a thread
behind a `Receiver`; in production it is any process with a control socket.
"""

from __future__ import annotations

import asyncio
import errno
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from postern import IsolationError, Sandbox, SandboxProfile, _sandbox, available
from postern.handlers import Handoff, HandoffError, Receiver, on_thread, to_service, to_stdio
from postern.tcp import TcpSocketHatch
from postern.unix import UnixSocketHatch

pytestmark = pytest.mark.skipif(not available(), reason='requires Linux + bubblewrap')
requires_root = pytest.mark.skipif(os.geteuid() != 0, reason='a uid drop needs root')

# Connects to each port given on argv, sends its name, half-closes, and prints the reply.
_CLIENT = """
import socket, sys
for port in sys.argv[1:]:
    with socket.create_connection(('127.0.0.1', int(port)), timeout=10) as conn:
        conn.sendall(b'hello ' + port.encode())
        conn.shutdown(socket.SHUT_WR)
        reply = b''
        while chunk := conn.recv(4096):
            reply += chunk
        print(reply.decode())
"""


class _Echo:
    """A service that answers each connection with ``<tag>:<what it read>`` and records its handoffs."""

    def __init__(self, path: pathlib.Path, tag: str) -> None:
        self.receiver = Receiver(path)
        self.tag = tag
        self.handoffs: list[Handoff] = []
        self.ended: list[int | None] = []
        self.serving: list[threading.Thread] = []
        self.receiving = threading.Thread(target=self._receive, daemon=True)
        self.receiving.start()

    def _receive(self) -> None:
        while True:
            try:
                handoff = self.receiver.receive()
            except HandoffError:
                continue
            except OSError:
                return  # the receiver was closed
            self.handoffs.append(handoff)
            serving = threading.Thread(target=self._serve, args=(handoff,), daemon=True)
            self.serving.append(serving)
            serving.start()

    def _serve(self, handoff: Handoff) -> None:
        with handoff.accept_connections() as connection_queue:
            for conn in connection_queue:
                with conn:
                    data = b''
                    while chunk := conn.recv(4096):
                        data += chunk
                    conn.sendall(f'{self.tag}:'.encode() + data)
        self.ended.append(handoff.guest_port)  # closed: its descriptors are free

    def close(self) -> None:
        """Close the receiver, and wait out every thread that holds or closes descriptor numbers."""
        self.receiver.close()
        self.receiving.join(10)
        assert not self.receiving.is_alive(), 'the receiver outlived its close'
        for serving in self.serving:  # complete: receiving, which appends to it, has ended
            serving.join(10)
            assert not serving.is_alive(), 'a handoff outlived its launch'


@pytest.fixture
def echo(tmp_path: pathlib.Path) -> Iterator[Callable[[str], _Echo]]:
    services: list[_Echo] = []

    def make(tag: str) -> _Echo:
        service = _Echo(tmp_path / f'{tag}.sock', tag)
        services.append(service)
        return service

    yield make
    # A service thread outliving its test holds or closes descriptor numbers under the next one's feet.
    for service in services:
        service.close()


def _client(*ports: int) -> list[str]:
    return ['python3', '-c', _CLIENT, *(str(port) for port in ports)]


def test_the_guest_reaches_each_service_on_its_port(echo):
    files, git = echo('files'), echo('git')
    hatches = [
        TcpSocketHatch(8080, to_service(files.receiver.path)),
        TcpSocketHatch(9418, to_service(git.receiver.path)),
    ]
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox:
        result = sandbox.run(_client(8080, 9418), timeout=30)
    assert result.ok, result.stderr
    assert result.stdout.splitlines() == ['files:hello 8080', 'git:hello 9418']


def _answer_with_token(connection: socket.socket, launch_token: bytes) -> None:
    received = b''
    while chunk := connection.recv(4096):
        received += chunk
    connection.sendall(launch_token + b':' + received)


def test_a_port_is_served_in_the_controller_by_a_function_and_by_a_command():
    hatches = [TcpSocketHatch(8080, on_thread(_answer_with_token)), TcpSocketHatch(9000, to_stdio(['cat']))]
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox:
        result = sandbox.run(_client(8080, 9000), timeout=30, launch_token=b'launch-3')
    assert result.ok, result.stderr
    assert result.stdout.splitlines() == ['launch-3:hello 8080', 'hello 9000']


def test_a_port_is_served_in_a_service_by_the_handlers_that_serve_one_in_the_controller(tmp_path: pathlib.Path):
    handler = on_thread(_answer_with_token)
    with Receiver(tmp_path / 'service.sock') as receiver:
        serving = threading.Thread(target=receiver.serve, args=(handler,))
        serving.start()
        try:
            with Sandbox(SandboxProfile(), hatch=TcpSocketHatch(8080, to_service(receiver.path))) as sandbox:
                results = [
                    sandbox.run(_client(8080), timeout=30, launch_token=token) for token in (b'launch-1', b'launch-2')
                ]
        finally:
            receiver.close()
            serving.join(30)
    assert not serving.is_alive(), 'serve() did not return once its receiver was closed'
    assert [result.stderr for result in results if not result.ok] == []
    assert [result.stdout.strip() for result in results] == ['launch-1:hello 8080', 'launch-2:hello 8080']


_BOTH_KINDS = """
import os, socket
for conn in (socket.socket(socket.AF_UNIX), socket.socket()):
    with conn:
        conn.connect(os.environ['POSTERN_HATCH_FILES'] if conn.family == socket.AF_UNIX else ('127.0.0.1', 8080))
        conn.sendall(b'hello')
        conn.shutdown(socket.SHUT_WR)
        reply = b''
        while chunk := conn.recv(4096):
            reply += chunk
        print(reply.decode())
"""


def test_one_sandbox_carries_a_unix_and_a_tcp_socket_hatch_whose_handlers_are_called_in_their_order(echo):
    service = echo('service')
    order: list[tuple[str | None, int | None]] = []

    def recording(handler: Callable[[Handoff], None]) -> Callable[[Handoff], None]:
        def record(handoff: Handoff) -> None:
            order.append((handoff.name, handoff.guest_port))
            handler(handoff)

        return record

    hatches = [
        TcpSocketHatch(8080, recording(to_service(service.receiver.path))),
        UnixSocketHatch('files', recording(on_thread(_answer_with_token))),
    ]
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox:
        result = sandbox.run(['python3', '-c', _BOTH_KINDS], timeout=30, launch_token=b'launch-4')
    assert result.ok, result.stderr
    assert result.stdout.splitlines() == ['launch-4:hello', 'service:hello']
    assert order == [(None, 8080), ('files', None)]


def test_a_port_below_1024_needs_no_capability_in_the_guest(echo):
    service = echo('web')
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(80, to_service(service.receiver.path))]) as sandbox:
        result = sandbox.run(_client(80), timeout=30)
    assert result.ok, result.stderr
    assert result.stdout == 'web:hello 80\n'


def test_each_launch_hands_over_its_own_listener_and_ends_it(echo):
    service = echo('files')
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        for _ in range(2):
            assert sandbox.run(_client(8080), timeout=30).stdout == 'files:hello 8080\n'
    assert len(service.handoffs) == 2
    first, second = (handoff.listener for handoff in service.handoffs)
    assert first is not second
    _wait_for(lambda: service.ended == [8080, 8080])


def _exited_ok(process) -> bool:
    with process:
        return process.communicate(30).ok


def _aexited_ok(starting) -> bool:
    async def main():
        async with await starting as process:
            return (await process.communicate(30)).ok

    return asyncio.run(main())


_LAUNCHES = {
    'run': lambda s, t: s.run(['true'], timeout=30, launch_token=t).ok,
    'run_bash': lambda s, t: s.run_bash('true', timeout=30, launch_token=t).ok,
    'run_python': lambda s, t: s.run_python('pass', timeout=30, launch_token=t).ok,
    'start': lambda s, t: _exited_ok(s.start(['true'], launch_token=t)),
    'start_bash': lambda s, t: _exited_ok(s.start_bash('true', launch_token=t)),
    'start_python': lambda s, t: _exited_ok(s.start_python('pass', launch_token=t)),
    'astart': lambda s, t: _aexited_ok(s.astart(['true'], launch_token=t)),
    'astart_bash': lambda s, t: _aexited_ok(s.astart_bash('true', launch_token=t)),
    'astart_python': lambda s, t: _aexited_ok(s.astart_python('pass', launch_token=t)),
}


@pytest.mark.parametrize('method', list(_LAUNCHES))
def test_a_launch_hands_its_service_the_token_the_caller_gave_it(echo, method):
    service = echo('files')
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        assert _LAUNCHES[method](sandbox, b'launch-17')
    _wait_for(lambda: service.ended == [8080])  # the service takes the handoff on a thread of its own
    assert [handoff.token for handoff in service.handoffs] == [b'launch-17']


def test_a_sandbox_without_a_hatch_runs_a_launch_given_a_token():
    with Sandbox(SandboxProfile()) as sandbox:
        assert sandbox.run(['true'], timeout=30, launch_token=b'launch-17').ok


def test_successive_launches_each_carry_their_own_token(echo):
    service = echo('files')
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        assert sandbox.run(_client(8080), timeout=30, launch_token=b'first').ok
        assert sandbox.run(_client(8080), timeout=30).ok
    _wait_for(lambda: service.ended == [8080, 8080])
    assert [handoff.token for handoff in service.handoffs] == [b'first', b'']


def test_a_port_busy_on_the_host_is_free_in_the_guest(echo):
    service = echo('files')
    with socket.create_server(('127.0.0.1', 0)) as host_listener:
        port = host_listener.getsockname()[1]
        with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(port, to_service(service.receiver.path))]) as sandbox:
            result = sandbox.run(_client(port), timeout=30)
    assert result.ok, result.stderr
    assert result.stdout == f'files:hello {port}\n'


def test_the_guest_cannot_take_a_tcp_socket_hatchs_port(echo):
    service = echo('files')
    probe = (
        'import socket\n'
        'try:\n'
        '    socket.create_server(("127.0.0.1", 8080))\n'
        '    print("bound")\n'
        'except OSError as exc:\n'
        '    print(exc.errno)\n'
    )
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        result = sandbox.run_python(probe)
    assert result.ok, result.stderr
    assert result.stdout.strip() == str(errno.EADDRINUSE)


def test_ipv6_loopback_reaches_the_service_too(echo):
    service = echo('files')
    probe = (
        'import socket\n'
        'try:\n'
        '    conn = socket.create_connection(("::1", 8080), timeout=10)\n'
        'except OSError as exc:\n'
        '    print("no-ipv6", exc)\n'
        'else:\n'
        '    conn.sendall(b"v6"); conn.shutdown(socket.SHUT_WR); print(conn.recv(64).decode())\n'
    )
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        result = sandbox.run_python(probe)
    assert result.ok, result.stderr
    if result.stdout.startswith('no-ipv6'):
        pytest.skip(f'the guest has no IPv6 loopback here: {result.stdout.strip()}')
    assert result.stdout.strip() == 'files:v6'


def test_the_guest_inherits_no_launch_descriptors(echo):
    service = echo('files')
    listing = 'import os; print(" ".join(sorted(os.listdir("/proc/self/fd"))))'
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        result = sandbox.run(['python3', '-c', listing], timeout=30)
    assert result.ok, result.stderr
    # 3 is the listing's own descriptor on /proc/self/fd, the lowest free one.
    assert result.stdout.split() == ['0', '1', '2', '3']


def test_the_guest_still_has_no_route_out(echo):
    service = echo('files')
    probe = (
        'import socket\n'
        'try:\n'
        '    socket.create_connection(("1.1.1.1", 80), timeout=3)\n'
        '    print("reached")\n'
        'except OSError as exc:\n'
        '    print(type(exc).__name__)\n'
    )
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        result = sandbox.run_python(probe)
    assert result.ok, result.stderr
    assert result.stdout.strip() != 'reached'


def test_an_unreachable_service_fails_the_launch_before_the_guest_runs(tmp_path):
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(tmp_path / 'nobody.sock'))]) as sandbox:
        with pytest.raises(ConnectionError, match=r'nobody\.sock'):
            sandbox.start(['touch', '/workspace/ran'])
        assert not (sandbox.workspace / 'ran').exists()


def test_a_service_after_an_unreachable_one_is_never_left_holding_a_listener(echo, tmp_path):
    first = echo('files')
    hatches = [
        TcpSocketHatch(8080, to_service(first.receiver.path)),
        TcpSocketHatch(8081, to_service(tmp_path / 'nobody.sock')),
    ]
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox, pytest.raises(ConnectionError, match=r'nobody\.sock'):
        sandbox.start(['true'])
    _wait_for(lambda: first.ended == [8080])


def test_a_guest_that_dies_in_setup_reports_bwraps_error(echo):
    service = echo('files')
    profile = SandboxProfile(required_ro_binds=[('/nonexistent-bind-source', '/x')])
    with Sandbox(profile, hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        result = sandbox.run(['true'], timeout=30)
    assert not result.ok
    assert 'nonexistent-bind-source' in result.stderr


def _with_a_missing_bind_source(tmp_path: pathlib.Path, _patch: pytest.MonkeyPatch) -> SandboxProfile:
    return SandboxProfile(required_ro_binds=[(str(tmp_path / 'missing'), '/x')])


def _with_a_bind_target_that_cannot_be_made(tmp_path: pathlib.Path, _patch: pytest.MonkeyPatch) -> SandboxProfile:
    # /usr is bound read-only, so bwrap cannot make a mount point under it. bwrap
    # makes its binds in order, so this fails after every bind before it was made.
    return SandboxProfile(required_ro_binds=[(str(tmp_path), '/usr/postern-no-such-mount-point')])


def _with_an_init_that_cannot_be_executed(tmp_path: pathlib.Path, patch: pytest.MonkeyPatch) -> SandboxProfile:
    init = tmp_path / 'init'
    init.write_bytes(b'')
    init.chmod(0o644)
    patch.setattr(_sandbox, '_PACKAGED_INIT', init)
    return SandboxProfile()


@pytest.mark.parametrize(
    'profile',
    [_with_a_missing_bind_source, _with_a_bind_target_that_cannot_be_made, _with_an_init_that_cannot_be_executed],
)
def test_a_launch_that_bwrap_cannot_set_up_hands_its_service_nothing(echo, tmp_path, monkeypatch, profile):
    service = echo('files')
    hatches = [TcpSocketHatch(8080, to_service(service.receiver.path))]
    with monkeypatch.context() as patch, Sandbox(profile(tmp_path, patch), hatch=hatches) as broken:
        result = broken.run(['true'], timeout=30, launch_token=b'cannot-set-up')
    assert not result.ok
    assert result.stderr.startswith('bwrap: '), result.stderr
    # The service takes handoffs in the order they were sent, so one from the broken launch would come first.
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox:
        assert sandbox.run(['true'], timeout=30, launch_token=b'set-up').ok
    _wait_for(lambda: [handoff.token for handoff in service.handoffs][-1:] == [b'set-up'])
    assert [handoff.token for handoff in service.handoffs] == [b'set-up']


def test_a_launch_whose_init_never_says_that_it_runs_raises(tmp_path, monkeypatch):
    init = tmp_path / 'init'
    init.write_text('#!/bin/sh\nexec sleep 60\n')
    init.chmod(0o755)
    monkeypatch.setattr(_sandbox, '_INFO_TIMEOUT_S', 1.0)
    monkeypatch.setattr(_sandbox, '_PACKAGED_INIT', init)
    with (
        Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(tmp_path / 'service.sock'))]) as sandbox,
        pytest.raises(IsolationError, match=r'did not start the guest init within 1\.0s'),
    ):
        sandbox.start(['true'])


def test_an_init_that_ends_without_saying_that_it_runs_hands_its_service_nothing(echo, tmp_path, monkeypatch):
    # What an init built before --hold existed does with the flag.
    init = tmp_path / 'init'
    init.write_text('#!/bin/sh\necho "usage: postern-init" >&2\nexit 2\n')
    init.chmod(0o755)
    service = echo('files')
    hatches = [TcpSocketHatch(8080, to_service(service.receiver.path))]
    with monkeypatch.context() as patch:
        patch.setattr(_sandbox, '_PACKAGED_INIT', init)
        with Sandbox(SandboxProfile(), hatch=hatches) as stale:
            result = stale.run(['true'], timeout=30, launch_token=b'stale-init')
    assert result.returncode == 2
    assert result.stderr == 'usage: postern-init\n'
    # The service takes handoffs in the order they were sent, so one from the stale launch would come first.
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox:
        assert sandbox.run(['true'], timeout=30, launch_token=b'set-up').ok
    _wait_for(lambda: [handoff.token for handoff in service.handoffs][-1:] == [b'set-up'])
    assert [handoff.token for handoff in service.handoffs] == [b'set-up']


def test_a_launch_that_cannot_make_its_hold_leaves_no_descriptor_open(tmp_path, monkeypatch):
    def out_of_descriptors(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(tmp_path / 'service.sock'))]) as sandbox:
        monkeypatch.setattr(_sandbox.socket, 'socketpair', out_of_descriptors)
        before = sorted(os.listdir('/proc/self/fd'))
        with pytest.raises(OSError, match='Too many open files'):
            sandbox.start(['true'])
        assert sorted(os.listdir('/proc/self/fd')) == before


def test_a_guest_port_in_use_by_another_tcp_socket_hatch_is_refused_up_front(tmp_path):
    with pytest.raises(ValueError, match=r'more than once: \[8080\]'):
        Sandbox(
            hatch=[
                TcpSocketHatch(8080, to_service(tmp_path / 'a.sock')),
                TcpSocketHatch(8080, to_service(tmp_path / 'b.sock')),
            ]
        )


def test_verify_proves_a_tcp_socket_hatch_can_be_handed_to_its_service(echo):
    service = echo('files')
    with Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(service.receiver.path))]) as sandbox:
        sandbox.verify()
    _wait_for(lambda: service.ended == [8080])


def test_verify_fails_while_a_service_is_down(tmp_path):
    with (
        Sandbox(SandboxProfile(), hatch=[TcpSocketHatch(8080, to_service(tmp_path / 'nobody.sock'))]) as sandbox,
        pytest.raises(ConnectionError, match=r'nobody\.sock'),
    ):
        sandbox.verify()


def _wait_for(condition: Callable[[], bool], timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError('condition not met in time')
        time.sleep(0.02)


@pytest.fixture
def reachable_binaries(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """The init and port opener every launch here uses, where a uid-dropped process can reach them.

    pytest's temp root is 0700. Yields the init's path, for a child interpreter to be pointed at.
    """
    directory = pathlib.Path(tempfile.mkdtemp())
    try:
        directory.chmod(0o755)
        for source in (_sandbox._PACKAGED_INIT, _sandbox._PACKAGED_LISTEN):
            shutil.copy(source, directory / source.name)
        monkeypatch.setattr(_sandbox, '_PACKAGED_LISTEN', directory / _sandbox._PACKAGED_LISTEN.name)
        monkeypatch.setattr(_sandbox, '_PACKAGED_INIT', directory / _sandbox._PACKAGED_INIT.name)
        yield str(_sandbox._PACKAGED_INIT)
    finally:
        shutil.rmtree(directory)


# Run in a child whose bounding set lacks CAP_SYS_PTRACE, as in a default container:
# root keeps it otherwise, and with it the controller could open the namespace itself.
_NO_PTRACE_CONTROLLER = """
import os, sys, threading
from postern import Sandbox, SandboxProfile, _sandbox
from postern.handlers import Receiver, to_service
from postern.tcp import TcpSocketHatch
_sandbox._PACKAGED_INIT = _sandbox._PACKAGED_INIT.__class__(sys.argv[1])
_sandbox._PACKAGED_LISTEN = _sandbox._PACKAGED_LISTEN.__class__(sys.argv[2])
effective = int([l for l in open('/proc/self/status') if l.startswith('CapEff')][0].split()[1], 16)
assert not effective >> 19 & 1, 'the controller still holds CAP_SYS_PTRACE'
with Receiver(sys.argv[3]) as receiver:
    def serve():
        with receiver.receive() as handoff:
            while (conn := handoff.accept()) is not None:
                with conn:
                    conn.sendall(b'reached')
    threading.Thread(target=serve, daemon=True).start()
    profile = SandboxProfile(host_uid=65534, host_gid=65534)
    probe = 'import socket; print(socket.create_connection(("127.0.0.1", 8080), timeout=10).recv(16).decode())'
    hatches = [TcpSocketHatch(8080, to_service(receiver.path))]
    with Sandbox(profile, hatch=hatches) as sandbox:
        result = sandbox.run(['python3', '-c', probe], timeout=30)
print(result.returncode, result.stdout.strip(), result.stderr.strip()[-300:])
"""


@requires_root
@pytest.mark.skipif(shutil.which('setpriv') is None, reason='needs setpriv to drop CAP_SYS_PTRACE')
def test_a_root_controller_dropping_to_host_uid_needs_no_ptrace_capability(child_prelude, reachable_binaries, tmp_path):
    listen = str(_sandbox._PACKAGED_LISTEN)
    child = subprocess.run(
        [
            'setpriv',
            '--bounding-set=-sys_ptrace',
            sys.executable,
            '-c',
            child_prelude + _NO_PTRACE_CONTROLLER,
            reachable_binaries,
            listen,
            str(tmp_path / 'h.sock'),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert child.returncode == 0, child.stderr
    assert child.stdout.split(None, 2)[:2] == ['0', 'reached'], child.stdout
