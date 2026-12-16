"""The socket is the capability: the handlers that serve one in the controller.

Exercises `to_stdio`, `to_stdio_of` and `on_thread` over a Unix socket bound as a
launch binds one, speaking exactly what a guest would: raw bytes, both
directions, nothing else. No bubblewrap needed, since this tests the handlers and
not the sandbox, which means the motivating case (a real ``git clone`` reaching a
real ``git upload-pack``, via the same in-guest connector the sandbox binds in) is
covered here too, on any platform with git.
"""

import contextlib
import dataclasses
import logging
import os
import pathlib
import socket
import struct
import subprocess
import sys
import threading
import time

import pytest

from postern import handlers
from postern._sandbox import _CONNECT_SRC
from postern.handlers import Process, Stream, on_thread, to_stdio, to_stdio_of
from postern.unix import UnixSocketHatch, git_url

_DEADLINE = 10.0


def _dial(hatch, timeout=_DEADLINE):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect(hatch.socket_path)
    return sock


def _recv_all(sock):
    raw = b''
    while chunk := sock.recv(65536):
        raw += chunk
    return raw


def _exchange(hatch, payload):
    """Send ``payload``, half-close, and read everything the host sends back.

    Sends on a second thread and reads on this one, because a stream is genuinely
    bidirectional: a test that wrote everything before reading would wedge on its
    own socket buffers as soon as the payload outgrew them (as a real client such
    as git never does, since it interleaves).
    """
    with _dial(hatch, timeout=_DEADLINE * 3) as sock:

        def send():
            with contextlib.suppress(OSError):
                sock.sendall(payload)
                sock.shutdown(socket.SHUT_WR)

        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        raw = _recv_all(sock)
        sender.join(_DEADLINE)
    return raw


def _reaped(verdict):
    """Whether postern has finished with this verdict's command.

    Reads ``returncode`` rather than calling ``poll()``: poll *is* the reap, so a
    test that polls sets ``returncode`` itself and `_reap` then declines to signal
    the process group — switching off part of what is under test.
    """
    return verdict.proc is not None and verdict.proc.returncode is not None


def _until(predicate, deadline=_DEADLINE):
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return False


# -- to_stdio: a subprocess's stdio ------------------------------------------ #
def test_subprocess_stdio_is_spliced_both_ways(serve):
    hatch = serve(to_stdio(['cat']))
    assert _exchange(hatch, b'round trip') == b'round trip'


def test_large_payload_streams_without_a_ceiling(serve):
    # No body buffering anywhere on this path: 8 MiB through `cat`, no cap configured.
    payload = os.urandom(8 * 1024 * 1024)
    hatch = serve(to_stdio(['cat']))
    assert _exchange(hatch, payload) == payload


def test_subprocess_environment_is_scrubbed_not_inherited(serve, monkeypatch):
    # The subprocess is the thing chewing on guest bytes, so it must not inherit
    # the controller's environment (where the secrets the hatch exists to
    # withhold live). PATH survives so a bare argv still resolves.
    monkeypatch.setenv('POSTERN_TEST_SECRET', 'do-not-leak')
    received = _exchange(serve(to_stdio(['env'])), b'')
    assert b'do-not-leak' not in received
    assert b'PATH=' in received


def test_explicit_environment_is_passed_through(serve):
    hatch = serve(to_stdio(['env'], env={'MARKER': 'set-by-host'}))
    assert b'MARKER=set-by-host' in _exchange(hatch, b'')


def test_subprocess_stderr_is_not_merged_into_the_stream(serve):
    # A command's diagnostics quote host paths, so relaying them would map the
    # host filesystem for the guest. Only stdout is the stream.
    hatch = serve(to_stdio(['sh', '-c', 'echo on-stdout; echo /srv/secret >&2']))
    received = _exchange(hatch, b'')
    assert received.strip() == b'on-stdout'
    assert b'/srv/secret' not in received


def test_cwd_is_honoured(serve, tmp_path):
    (tmp_path / 'marker').write_text('here\n')
    hatch = serve(to_stdio(['cat', 'marker'], cwd=tmp_path))
    assert _exchange(hatch, b'') == b'here\n'


def test_a_command_is_checked_when_its_handler_is_made():
    with pytest.raises(ValueError, match=r'to_stdio\(argv\) requires a command'):
        to_stdio([])
    with pytest.raises(ValueError, match=r'stderr=subprocess\.PIPE is not supported'):
        to_stdio(['cat'], stderr=subprocess.PIPE)
    with pytest.raises(ValueError, match=r'stderr=subprocess\.STDOUT is not supported'):
        to_stdio(['cat'], stderr=subprocess.STDOUT)


@pytest.mark.parametrize('make', [on_thread, to_stdio_of], ids=['on_thread', 'to_stdio_of'])
def test_a_handler_is_made_from_a_callable_and_a_positive_cap(make):
    with pytest.raises(TypeError, match='takes a callable'):
        make(['cat'])
    with pytest.raises(ValueError, match='max_conns must be at least 1'):
        make(lambda *_args: None, max_conns=0)
    with pytest.raises(TypeError, match='max_conns must be an int'):
        make(lambda *_args: None, max_conns=2.0)


# -- to_stdio_of: the chooser is the policy ---------------------------------- #
def test_a_refusal_closes_with_no_bytes(serve):
    hatch = serve(to_stdio_of(lambda _stream: None))
    assert _exchange(hatch, b'let me in') == b''


def test_the_chooser_sees_the_hatch_name_and_the_launch_token(serve):
    seen = []

    def choose(stream):
        seen.append((stream.hatch, stream.token, isinstance(stream, Stream)))
        # No verdict: an implicit None is the refusal.

    _exchange(serve(to_stdio_of(choose), name='repo_one', token=b'launch-7'), b'')
    assert seen == [('repo_one', b'launch-7', True)]


def test_the_chooser_may_write_a_preamble_on_the_raw_connection(serve):
    # The raw conn is reachable for a banner/preamble, even though policy that
    # parses guest bytes is what a per-resource socket exists to avoid.
    def choose(stream):
        stream.conn.sendall(b'postern/1 ')
        return Process(['cat'])

    assert _exchange(serve(to_stdio_of(choose)), b'body') == b'postern/1 body'


def test_a_raising_chooser_does_not_poison_the_hatch(serve):
    calls = []

    def choose(_stream):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError('boom')
        return Process(['cat'])

    hatch = serve(to_stdio_of(choose))
    assert _exchange(hatch, b'first') == b''  # contained to its own connection
    assert _exchange(hatch, b'second') == b'second'  # slot was released


# -- resource limits: max_conns gates accepting, not just dispatch ---------- #
def test_max_conns_stops_accepting_rather_than_queueing_fds(serve):
    started = threading.Semaphore(0)
    release = threading.Event()

    def choose(_stream):
        started.release()
        release.wait(_DEADLINE)  # hold the slot, then refuse (implicit None)

    hatch = serve(to_stdio_of(choose, max_conns=1))
    with _dial(hatch), _dial(hatch):  # the second is taken by the kernel's backlog, not by postern
        assert started.acquire(timeout=_DEADLINE)  # the one slot is in use
        assert not started.acquire(timeout=0.5)  # no second chooser runs
        release.set()
        assert started.acquire(timeout=_DEADLINE)  # freed slot picks it up


# -- abrupt guest death ------------------------------------------------------ #
def test_guest_reset_mid_splice_reaps_the_subprocess_and_frees_the_slot(serve):
    verdicts = []

    def choose(_stream):
        verdicts.append(Process(['cat']))
        return verdicts[-1]

    hatch = serve(to_stdio_of(choose, max_conns=1, grace=1.0))
    with _dial(hatch) as sock:
        sock.sendall(b'half a request')
        # The verdict describes the command; postern spawns it, so `proc` appears
        # a moment after the chooser returns.
        assert _until(lambda: bool(verdicts) and verdicts[0].proc is not None)
        # RST rather than a clean FIN at the close: the guest was killed, not closed.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    assert _until(lambda: _reaped(verdicts[0]))  # no host process left running
    assert _exchange(hatch, b'after') == b'after'  # the single slot came back


def test_a_subprocess_that_ignores_stdin_eof_is_terminated_when_the_launch_ends(serve):
    # The chooser's contract is that the command exits on stdin EOF. One that does
    # not owns its connection for as long as it runs, since with the socket as its
    # stdio there is no separate signal to notice, so the launch ending is what ends it.
    verdicts = []

    def choose(_stream):
        verdicts.append(Process(['sh', '-c', 'exec sleep 60']))
        return verdicts[-1]

    hatch = serve(to_stdio_of(choose, grace=1.0))
    with _dial(hatch):
        assert _until(lambda: bool(verdicts) and verdicts[0].proc is not None)
        assert not _reaped(verdicts[0])  # still running: nothing has ended it
        hatch.close()
        assert _reaped(verdicts[0]), 'the launch ended with its command still running'
        assert verdicts[0].proc.returncode != 0  # signalled, not a clean exit


# -- on_thread: your function per connection --------------------------------- #
def _echo_with_token(connection, launch_token):
    received = b''
    while chunk := connection.recv(65536):
        received += chunk
    connection.sendall(launch_token + b':' + received)


def _postern_threads():
    return sorted(thread.name for thread in threading.enumerate() if thread.name.endswith(('-accept', '-conn')))


def test_a_function_serves_each_connection_with_the_launch_token(serve):
    hatch = serve(on_thread(_echo_with_token), token=b'launch-7')
    assert _exchange(hatch, b'one') == b'launch-7:one'
    assert _exchange(hatch, b'two') == b'launch-7:two'


def test_the_connection_is_closed_when_the_function_returns(serve):
    connections = []
    hatch = serve(on_thread(lambda connection, _token: connections.append(connection)))
    assert _exchange(hatch, b'') == b'', 'the guest reads end-of-stream once the function has returned'
    assert _until(lambda: bool(connections) and connections[0].fileno() == -1)


def test_a_function_that_raises_drops_its_connection_and_is_warned_of_escaped(serve, caplog):
    calls = []

    def handle(connection, launch_token):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError('guest said\nWARNING forged line')
        _echo_with_token(connection, launch_token)

    hatch = serve(on_thread(handle), name='files')
    with caplog.at_level(logging.DEBUG, logger='postern.handlers'):
        assert _exchange(hatch, b'first') == b''
        assert _exchange(hatch, b'second') == b':second', 'the hatch serves on'
        assert _until(lambda: any('handler traceback' in r.getMessage() for r in caplog.records))
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert [r.getMessage().startswith('handler raised for hatch files: ') for r in warnings] == [True]
    for record in caplog.records:
        assert record.exc_info is None
        assert '\n' not in record.getMessage()


@pytest.mark.parametrize('gone', [BrokenPipeError, ConnectionResetError, ConnectionAbortedError])
def test_a_function_that_raises_because_the_guest_went_away_is_logged_at_debug_only(serve, caplog, gone):
    def handle(connection, _token):
        connection.recv(16)
        raise gone('the guest went away')

    hatch = serve(on_thread(handle), name='files')
    with caplog.at_level(logging.DEBUG, logger='postern.handlers'):
        assert _exchange(hatch, b'x') == b''
        assert _until(lambda: any('ended early' in r.getMessage() for r in caplog.records))
    assert [(r.levelno, r.getMessage()) for r in caplog.records] == [
        (logging.DEBUG, f"a connection on hatch files ended early: '{gone.__name__}: the guest went away'")
    ]


def test_a_function_that_raises_once_its_launch_has_ended_is_logged_at_debug_only(serve, caplog):
    entered = threading.Event()

    def handle(connection, _token):
        entered.set()
        if not connection.recv(1):  # the guest sends nothing: only the launch ending returns this
            raise RuntimeError('short read')

    hatch = serve(on_thread(handle), name='files')
    with _dial(hatch), caplog.at_level(logging.DEBUG, logger='postern.handlers'):
        assert entered.wait(_DEADLINE)
        hatch.close()
    assert [(r.levelno, r.getMessage()) for r in caplog.records if r.levelno != logging.INFO] == [
        (logging.DEBUG, "the launch ended with a connection in flight on hatch files: 'RuntimeError: short read'")
    ]


def test_a_function_runs_for_at_most_max_conns_connections_at_once(serve):
    running = threading.Semaphore(0)
    release = threading.Event()

    def handle(_connection, _token):
        running.release()
        release.wait(_DEADLINE)

    hatch = serve(on_thread(handle, max_conns=2))
    with _dial(hatch), _dial(hatch), _dial(hatch):
        assert running.acquire(timeout=_DEADLINE)
        assert running.acquire(timeout=_DEADLINE)
        assert not running.acquire(timeout=0.5), 'a third connection was served past the cap'
        release.set()
        assert running.acquire(timeout=_DEADLINE)


def test_ending_the_launch_ends_a_function_waiting_on_its_connection_and_waits_for_it(serve):
    entered = threading.Event()
    finished = []

    def handle(connection, _token):
        entered.set()
        connection.recv(1)  # the guest sends nothing: only the launch ending returns this
        finished.append(True)

    hatch = serve(on_thread(handle), name='waits')
    with _dial(hatch):
        assert entered.wait(_DEADLINE)
        assert _postern_threads() == ['postern-waits-accept', 'postern-waits-conn']
        hatch.close()
        assert finished == [True], 'the launch ended with its function still running'
        assert _postern_threads() == []


def test_a_function_that_outlives_the_launch_is_warned_of_and_left_running(serve, monkeypatch, caplog):
    entered, release = threading.Event(), threading.Event()

    def handle(_connection, _token):
        entered.set()
        release.wait(30)

    monkeypatch.setattr(handlers, '_END_TIMEOUT_S', 0.2)
    hatch = serve(on_thread(handle), name='stuck')
    try:
        with _dial(hatch), caplog.at_level(logging.WARNING, logger='postern.handlers'):
            assert entered.wait(_DEADLINE)
            began = time.monotonic()
            hatch.close()
            assert time.monotonic() - began < 2
        assert [r.getMessage() for r in caplog.records] == [
            'Unix socket hatch stuck: 1 thread(s) still serving 0.2 s after the launch ended'
        ]
    finally:
        release.set()
        assert _until(lambda: _postern_threads() == [])


def test_a_function_that_ends_its_own_launch_does_not_wait_for_itself(serve, caplog):
    took = []
    ended = threading.Event()

    def handle(_connection, _token):
        began = time.monotonic()
        try:
            hatch.close()
        finally:
            took.append(time.monotonic() - began)
            ended.set()

    hatch = serve(on_thread(handle))
    with _dial(hatch), caplog.at_level(logging.WARNING, logger='postern.handlers'):
        assert ended.wait(_DEADLINE)
    assert took[0] < 2
    assert caplog.records == []


# -- one hatch, many launches ------------------------------------------------ #
def test_each_launch_of_one_handler_gets_a_socket_and_threads_of_its_own(serve):
    handler = on_thread(_echo_with_token)
    one, two = serve(handler, token=b'one'), serve(handler, token=b'two')
    assert one.socket_path != two.socket_path
    assert _exchange(one, b'x') == b'one:x'
    one.close()
    assert _exchange(two, b'y') == b'two:y', 'one launch ending leaves another served'


def test_a_launch_logs_its_start_and_its_end_at_info(serve, caplog):
    with caplog.at_level(logging.INFO, logger='postern.handlers'):
        serve(to_stdio(['cat']), name='life').close()
    assert [(r.levelno, r.getMessage()) for r in caplog.records] == [
        (logging.INFO, 'Unix socket hatch life serving'),
        (logging.INFO, 'Unix socket hatch life stopped'),
    ]


def test_a_handler_that_raises_ends_the_handoff_and_logs_neither(serve, caplog):
    seen = []

    def refuse(handoff):
        seen.append(handoff)
        raise RuntimeError('not this launch')

    with caplog.at_level(logging.INFO, logger='postern.handlers'), pytest.raises(RuntimeError, match='not this launch'):
        serve(refuse)
    assert seen[0].listener.fileno() == -1
    assert caplog.records == []


def test_a_handoff_is_its_handlers_to_close_once_the_handler_has_returned(serve):
    kept = []
    served = serve(kept.append)
    (handoff,) = kept
    served.close()
    assert handoff.listener.fileno() != -1, 'postern closes nothing under the handler that took it'
    with handoff.accept_connections() as connection_queue:
        assert list(connection_queue) == [], 'the control connection hung up: the launch has ended'
    assert handoff.listener.fileno() == -1


def test_a_handler_with_a_thread_of_its_own_serves_until_the_launch_ends_and_closes_its_handoff(serve):
    started = []

    def serving(handoff):
        with handoff.accept_connections() as connection_queue:
            for connection in connection_queue:
                with connection:
                    connection.sendall(connection.recv(16))

    def handler(handoff):
        thread = threading.Thread(target=serving, args=(handoff,))
        thread.start()
        started.append((thread, handoff))

    served = serve(handler)
    assert _exchange(served, b'x') == b'x'
    ((thread, handoff),) = started
    assert thread.is_alive()
    served.close()
    thread.join(_DEADLINE)
    assert not thread.is_alive()
    assert handoff.listener.fileno() == -1


# -- names: the capability's identity in the guest -------------------------- #
def test_guest_name_and_env_var_are_derived_from_the_name():
    hatch = UnixSocketHatch('repo', to_stdio(['cat']))
    assert hatch.guest_name == 'repo'
    assert hatch.guest_env_var == 'POSTERN_HATCH_REPO'


@pytest.mark.parametrize('name', ['', 'has-dash', '../escape', 'a/b', '1st', 'with space'])
def test_unusable_names_are_refused_at_construction(name):
    with pytest.raises(ValueError, match='identifier'):
        UnixSocketHatch(name, to_stdio(['cat']))
    with pytest.raises(ValueError, match='identifier'):
        git_url(name)


def test_git_url_names_the_connector_and_the_guest_socket():
    assert git_url('repo') == 'ext::python3 /run/postern/connect.py /run/postern/repo.sock'
    assert git_url('repo', python='/opt/env/bin/python').startswith('ext::/opt/env/bin/python ')


# -- the motivating case: a real clone over the hatch ----------------------- #
_GIT_ENV = {
    'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
    'GIT_AUTHOR_NAME': 'postern',
    'GIT_AUTHOR_EMAIL': 'postern@example.invalid',
    'GIT_COMMITTER_NAME': 'postern',
    'GIT_COMMITTER_EMAIL': 'postern@example.invalid',
    # Ignore whatever the developer's own git config says, so the test is the
    # same everywhere (and so `protocol.ext.allow` is genuinely off by default).
    'GIT_CONFIG_GLOBAL': '/dev/null',
    'GIT_CONFIG_SYSTEM': '/dev/null',
}
_GIT_EXT = ['-c', 'protocol.ext.allow=always']

pytest_git = pytest.mark.skipif(not __import__('shutil').which('git'), reason='requires git')


def _git(*args, cwd=None):
    return subprocess.run(['git', *args], cwd=cwd, env=_GIT_ENV, capture_output=True, text=True, check=True)


@pytest.fixture
def origin_repo(tmp_path):
    """A real repository on the host, standing in for the one resource granted."""
    repo = tmp_path / 'origin'
    repo.mkdir()
    _git('init', '-q', '-b', 'main', cwd=repo)
    (repo / 'hello.txt').write_text('from the hatch\n')
    _git('add', 'hello.txt', cwd=repo)
    _git('commit', '-qm', 'initial', cwd=repo)
    return repo


def _ext_url(hatch):
    """The ``ext::`` URL for a host-side test: the real connector, the real socket."""
    return f'ext::{sys.executable} {pathlib.Path(_CONNECT_SRC).resolve()} {hatch.socket_path}'


@pytest_git
@pytest.mark.parametrize('version', ['0', '2'])
def test_git_clone_succeeds_over_the_hatch(serve, origin_repo, tmp_path, version):
    # The whole point, end to end: git's native pkt-line protocol over a raw
    # bidirectional stream, spliced to a real `git upload-pack`. Both wire
    # protocol versions, since v2 negotiates differently.
    hatch = serve(to_stdio(['git', 'upload-pack', str(origin_repo)]), name='repo')
    dest = tmp_path / f'clone{version}'
    _git(*_GIT_EXT, '-c', f'protocol.version={version}', 'clone', '-q', _ext_url(hatch), str(dest))
    assert (dest / 'hello.txt').read_text() == 'from the hatch\n'


@pytest_git
def test_upload_pack_hatch_cannot_be_talked_into_a_push(serve, origin_repo, tmp_path):
    # Read-only by construction: the service is part of the argv the host fixed,
    # so there is no verb for the guest to change and no path to validate.
    hatch = serve(to_stdio(['git', 'upload-pack', str(origin_repo)]), name='repo')
    work = tmp_path / 'work'
    url = _ext_url(hatch)
    _git(*_GIT_EXT, 'clone', '-q', url, str(work))
    (work / 'new.txt').write_text('pushed\n')
    _git('add', 'new.txt', cwd=work)
    _git('commit', '-qm', 'second', cwd=work)
    pushed = subprocess.run(
        ['git', *_GIT_EXT, 'push', url, 'main'],
        cwd=work,
        env=_GIT_ENV,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert pushed.returncode != 0
    assert not (origin_repo / 'new.txt').exists()  # the origin never took the write


@pytest_git
def test_two_named_hatches_are_two_separate_capabilities(serve, origin_repo, tmp_path):
    # One socket per resource is the security story: a guest holding the socket
    # for `open` has no way to name `closed`, because naming happens host-side.
    closed = tmp_path / 'closed'
    closed.mkdir()
    _git('init', '-q', '-b', 'main', cwd=closed)
    (closed / 'secret.txt').write_text('not for the guest\n')
    _git('add', 'secret.txt', cwd=closed)
    _git('commit', '-qm', 'secret', cwd=closed)

    open_hatch = serve(to_stdio(['git', 'upload-pack', str(origin_repo)]), name='open')
    closed_hatch = serve(to_stdio(['git', 'upload-pack', str(closed)]), name='closed')
    assert open_hatch.socket_path != closed_hatch.socket_path
    _git(*_GIT_EXT, 'clone', '-q', _ext_url(open_hatch), str(tmp_path / 'from-open'))
    assert (tmp_path / 'from-open' / 'hello.txt').exists()
    assert not (tmp_path / 'from-open' / 'secret.txt').exists()


# -- the in-guest connector -------------------------------------------------- #
def test_connector_reports_an_unreachable_hatch_without_a_traceback(tmp_path):
    result = subprocess.run(
        [sys.executable, _CONNECT_SRC, str(tmp_path / 'absent.sock')],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 1
    assert 'cannot reach the hatch' in result.stderr
    assert 'Traceback' not in result.stderr


def test_connector_pumps_stdio_to_the_hatch(serve):
    # The same connector the sandbox binds in, driven as a plain pipe filter.
    hatch = serve(to_stdio(['cat']))
    result = subprocess.run(
        [sys.executable, _CONNECT_SRC, hatch.socket_path],
        input=b'through the pump',
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout == b'through the pump'


# -- verdict types ----------------------------------------------------------- #
def test_verdicts_are_plain_data():
    # The connection is the command's stdio, so a verdict holds no pipes at all.
    declared = Process(['cat'], cwd='/tmp', env={'PATH': '/bin'})  # noqa: S108 — never opened
    assert declared.argv == ['cat']
    assert declared.proc is None  # nothing is spawned until it is attached to a connection
    assert dataclasses.is_dataclass(declared)

    left, right = socket.socketpair()
    with left, right:
        proc = subprocess.Popen(
            [sys.executable, '-c', 'pass'], stdin=right.fileno(), stdout=right.fileno(), start_new_session=True
        )
        try:
            assert Process.from_popen(proc).proc is proc
        finally:
            proc.wait(timeout=30)
