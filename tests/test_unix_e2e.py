"""End-to-end: sealed sandbox + Unix socket hatch, reached from both entrypoints.

Where ``test_unix_hatch`` covers the handlers, this covers the *wiring*: the socket
arrives inside the jail under its name, a guest with no network reaches it and
nothing else, and a **bare argv** entrypoint gets the capability, not just guest
Python. The clone is a real ``git clone`` inside bubblewrap against a real ``git
upload-pack`` on the host.

Requires Linux + bubblewrap (skipped elsewhere); the git tests additionally need git
on the host, which the default profile binds read-only into the guest.
"""

from __future__ import annotations

import errno
import logging
import os
import pathlib
import shutil
import subprocess
import threading
import time
from concurrent import futures

import pytest

from postern import Sandbox, SandboxProfile, available
from postern.handlers import HandoffError, Receiver, on_thread, to_service, to_stdio
from postern.unix import UnixSocketHatch, git_url

pytestmark = pytest.mark.skipif(not available(), reason='requires Linux + bubblewrap')

requires_git = pytest.mark.skipif(shutil.which('git') is None, reason='requires git')

_GIT_ENV = {
    'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
    'GIT_AUTHOR_NAME': 'postern',
    'GIT_AUTHOR_EMAIL': 'postern@example.invalid',
    'GIT_COMMITTER_NAME': 'postern',
    'GIT_COMMITTER_EMAIL': 'postern@example.invalid',
    'GIT_CONFIG_GLOBAL': '/dev/null',
    'GIT_CONFIG_SYSTEM': '/dev/null',
}

# Guest code: the hatch is a plain file at $POSTERN_HATCH_ECHO, so reaching it is
# connect + sendall + read — no relay, no client library, no protocol.
_GUEST = """
import os, socket
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(os.environ['POSTERN_HATCH_ECHO'])
sock.sendall(b'ping from the guest')
sock.shutdown(socket.SHUT_WR)
chunks = []
while (chunk := sock.recv(65536)):
    chunks.append(chunk)
print('STREAM', b''.join(chunks).decode())
"""


def _git(*args, cwd=None):
    return subprocess.run(['git', *args], cwd=cwd, env=_GIT_ENV, capture_output=True, text=True, check=True)


@pytest.fixture
def origin_repo(tmp_path):
    repo = tmp_path / 'origin'
    repo.mkdir()
    _git('init', '-q', '-b', 'main', cwd=repo)
    (repo / 'hello.txt').write_text('cloned through the hatch\n')
    _git('add', 'hello.txt', cwd=repo)
    _git('commit', '-qm', 'initial', cwd=repo)
    return repo


def test_guest_python_reaches_a_named_unix_socket_hatch():
    hatch = UnixSocketHatch('echo', to_stdio(['cat']))
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        result = sandbox.run_python(_GUEST)
    assert result.ok, result.stderr
    assert 'STREAM ping from the guest' in result.stdout


def test_guest_has_no_network_but_still_reaches_the_unix_socket_hatch():
    hatch = UnixSocketHatch('echo', to_stdio(['cat']))
    code = (
        'import socket\n'
        'try:\n'
        '    socket.create_connection(("1.1.1.1", 443), timeout=3); print("EGRESS")\n'
        'except OSError:\n'
        "    print('no-egress')\n" + _GUEST
    )
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        result = sandbox.run_python(code)
    assert result.ok, result.stderr
    assert 'no-egress' in result.stdout
    assert 'EGRESS' not in result.stdout
    assert 'STREAM ping from the guest' in result.stdout


def test_the_guest_cannot_change_the_mode_of_a_hatch_socket_it_can_still_reach():
    # The socket is the guest's by kernel uid unless bwrap drops to another, so only the read-only bind refuses this.
    hatch = UnixSocketHatch('echo', to_stdio(['cat']))
    code = (
        'import os\n'
        'try:\n'
        "    os.chmod(os.environ['POSTERN_HATCH_ECHO'], 0o600); print('CHANGED')\n"
        'except OSError as exc:\n'
        "    print('refused', exc.errno)\n" + _GUEST
    )
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        result = sandbox.run_python(code)
    assert result.ok, result.stderr
    assert f'refused {errno.EROFS}' in result.stdout
    assert 'STREAM ping from the guest' in result.stdout


@requires_git
def test_bare_argv_entrypoint_clones_through_the_hatch(origin_repo):
    # `git` is the work argv the init execs, with nothing in-guest to relay
    # through: the clone works because the hatch is a file the guest opens.
    hatch = UnixSocketHatch('repo', to_stdio(['git', 'upload-pack', str(origin_repo)]))
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        result = sandbox.run(
            ['git', '-c', 'protocol.ext.allow=always', 'clone', '-q', git_url('repo'), '/workspace/clone'],
            timeout=180,
        )
        assert result.ok, f'{result.returncode}: {result.stderr}'
        with sandbox.accessor() as workspace:
            assert (workspace / 'clone/hello.txt').read_bytes() == b'cloned through the hatch\n'


@requires_git
@pytest.mark.usefixtures('origin_repo')
def test_a_bare_entrypoint_without_the_hatch_reaches_nothing():
    # The control for the test above: the same argv with no hatch configured has
    # no socket to open, so the clone fails rather than quietly finding a route.
    sandbox = Sandbox(SandboxProfile())
    result = sandbox.run(
        ['git', '-c', 'protocol.ext.allow=always', 'clone', '-q', git_url('repo'), '/workspace/clone'],
        timeout=120,
    )
    sandbox.close()
    assert not result.ok


# Guest code: drive the bound-in connector as a *subprocess*, full duplex, with bulk
# bytes in both directions at once. This exercises `postern._stream_connect`, which
# is what the sandbox binds in and what every real guest (git included) goes
# through; a connector that stops draining its receive side while sending deadlocks
# the whole cycle.
_DUPLEX_GUEST = """
import os, subprocess, sys, threading

payload = %(size)d
connector = os.environ['POSTERN_CONNECT']
sock = os.environ['POSTERN_HATCH_DUPLEX']

proc = subprocess.Popen(
    [sys.executable, connector, sock],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
)
got = bytearray()

def read():
    while True:
        chunk = proc.stdout.read(65536)
        if not chunk:
            break
        got.extend(chunk)

def write():
    block = b'Q' * 65536
    try:
        for _ in range(payload // 65536):
            proc.stdin.write(block)
        proc.stdin.flush()
        proc.stdin.close()
    except OSError:
        pass

reader = threading.Thread(target=read); reader.start()
writer = threading.Thread(target=write); writer.start()
writer.join(180); reader.join(180)
proc.wait(60)
print('ECHOED', len(got), 'OF', payload)
"""


def test_bulk_bytes_move_both_ways_through_the_bound_in_connector() -> None:
    """Full-duplex bulk through the real connector, inside the jail.

    ``cat`` rather than git: git's phases are mostly half-duplex, so a clone passing
    says nothing about the full-duplex case.
    """
    size = 64 * 1024 * 1024
    hatch = UnixSocketHatch('duplex', to_stdio(['cat'], grace=5.0))
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
        result = sandbox.run_python(_DUPLEX_GUEST % {'size': size}, timeout=300)
    assert result.ok, f'guest failed: rc={result.returncode} {result.stderr[-800:]}'
    assert f'ECHOED {size} OF {size}' in result.stdout, result.stdout[-400:]


# -- what a launch gives a handler, and when --------------------------------- #
def _launch_threads() -> list[str]:
    return sorted(thread.name for thread in threading.enumerate() if thread.name.endswith(('-accept', '-conn')))


def test_a_handler_in_the_controller_serves_each_launch_its_own_socket_with_its_token():
    def handle(connection, launch_token):
        received = b''
        while chunk := connection.recv(65536):
            received += chunk
        connection.sendall(launch_token + b' heard ' + received)

    hatch = UnixSocketHatch('echo', on_thread(handle))
    with (
        Sandbox(SandboxProfile(), hatch=hatch) as sandbox,
        sandbox.start_python(_GUEST, launch_token=b'one') as first,
        sandbox.start_python(_GUEST, launch_token=b'two') as second,
    ):
        results = [first.communicate(timeout=60), second.communicate(timeout=60)]
    assert [result.stdout.strip() for result in results] == [
        'STREAM one heard ping from the guest',
        'STREAM two heard ping from the guest',
    ]
    assert _launch_threads() == [], 'a closed launch leaves none of its threads running'


def test_launches_started_from_several_threads_at_once_are_each_served_their_own_socket():
    def handle(connection, launch_token):
        received = b''
        while chunk := connection.recv(65536):
            received += chunk
        connection.sendall(launch_token + b' heard ' + received)

    tokens = [b'launch-%d' % number for number in range(4)]
    together = threading.Barrier(len(tokens))

    def launch(token):
        together.wait(timeout=30)
        result = sandbox.run_python(_GUEST, launch_token=token)
        assert result.ok, result.stderr
        return result.stdout.strip()

    hatch = UnixSocketHatch('echo', on_thread(handle))
    with Sandbox(SandboxProfile(), hatch=hatch) as sandbox, futures.ThreadPoolExecutor(len(tokens)) as pool:
        answers = list(pool.map(launch, tokens))
    assert answers == [f'STREAM {token.decode()} heard ping from the guest' for token in tokens]
    assert _launch_threads() == [], 'a closed launch leaves none of its threads running'


_HOLDING_GUEST = """
import os, socket, time
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(os.environ['POSTERN_HATCH_ECHO'])
sock.sendall(b'x')
time.sleep(60)
"""


def test_a_function_that_stops_and_closes_its_launch_while_another_thread_closes_it_is_not_held_up(caplog):
    serving = threading.Event()
    launched = []
    took = []

    def handle(connection, _token):
        connection.recv(1)
        serving.set()
        connection.recv(1)  # end-of-stream: the launch is being closed, and its guest is stopped
        began = time.monotonic()
        launched[0].terminate()
        launched[0].kill()
        launched[0].close()
        took.append(time.monotonic() - began)

    with Sandbox(SandboxProfile(), hatch=UnixSocketHatch('echo', on_thread(handle))) as sandbox:
        process = sandbox.start_python(_HOLDING_GUEST)
        launched.append(process)
        try:
            assert serving.wait(30), 'the guest never reached the hatch'
        finally:
            with caplog.at_level(logging.WARNING, logger='postern.handlers'):
                began = time.monotonic()
                process.close()
                closing = time.monotonic() - began
    assert took, 'the function did not return before the close did'
    assert took[0] < 2, 'the function waited for the close that was waiting for it'
    assert closing < 4
    assert caplog.records == []


def test_a_handler_is_called_once_the_sandbox_is_set_up_and_before_the_command_starts():
    seen = []

    def handler(handoff):
        time.sleep(0.3)  # long enough for a command that was not held to have written its file
        seen.append((handoff.name, handoff.guest_port, handoff.token, sorted(os.listdir(sandbox.workspace))))
        handoff.close()

    with Sandbox(SandboxProfile(), hatch=UnixSocketHatch('echo', handler)) as sandbox:
        result = sandbox.run_bash('touch /workspace/started', launch_token=b'launch-7')
        assert result.ok, result.stderr
        assert sorted(os.listdir(sandbox.workspace)) == ['started']
    assert seen == [('echo', None, b'launch-7', [])]


def test_a_handler_that_raises_fails_the_launch_unchanged_and_the_command_never_runs():
    class RefusedError(Exception):
        pass

    def refuse(_handoff):
        raise RefusedError('not this launch')

    with Sandbox(SandboxProfile(), hatch=UnixSocketHatch('echo', refuse)) as sandbox:
        with pytest.raises(RefusedError, match='not this launch'):
            sandbox.run_bash('touch /workspace/started')
        assert os.listdir(sandbox.workspace) == []
    assert _launch_threads() == []


def test_a_launch_that_bwrap_cannot_set_up_calls_no_handler(tmp_path):
    called = []
    profile = SandboxProfile(rootfs=tmp_path / 'no-such-rootfs')
    with Sandbox(profile, hatch=UnixSocketHatch('echo', called.append)) as sandbox:
        result = sandbox.run(['true'])
    assert not result.ok
    assert called == []


def test_a_unix_socket_hatch_is_served_by_a_service_in_another_thread_of_control(tmp_path: pathlib.Path):
    served = []

    def serve(receiver: Receiver) -> None:
        while True:
            try:
                handoff = receiver.receive()
            except HandoffError:
                continue
            except OSError:
                return  # the receiver was closed
            with handoff.accept_connections() as connection_queue:
                for connection in connection_queue:
                    with connection:
                        received = b''
                        while chunk := connection.recv(65536):
                            received += chunk
                        connection.sendall(handoff.token + b' via the service: ' + received)
                served.append((handoff.name, handoff.guest_port, handoff.token))

    with Receiver(tmp_path / 'control.sock') as receiver:
        service = threading.Thread(target=serve, args=(receiver,))
        service.start()
        try:
            hatch = UnixSocketHatch('echo', to_service(receiver.path))
            with Sandbox(SandboxProfile(), hatch=hatch) as sandbox:
                result = sandbox.run_python(_GUEST, launch_token=b'launch-9')
        finally:
            receiver.close()
            service.join(10)
    assert result.ok, result.stderr
    assert 'STREAM launch-9 via the service: ping from the guest' in result.stdout
    assert served == [('echo', None, b'launch-9')], 'the service saw the launch end'
