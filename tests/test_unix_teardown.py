"""Teardown invariants for a command per connection: nothing outlives its connection.

Each test pins one thing a hostile guest must not be able to make the host keep —
a subprocess, a slot, a thread, the ability to exit — after its connection is over.
No bubblewrap needed: the guest is only ever a socket client.

The command under test leaves a background child holding its stdout, because
postern must cope with a command it did not write. That child's liveness is observed
through a **heartbeat file** rather than its pid: when its parent exits it is
reparented to whatever is PID 1 (under ``tests/docker/run.sh``, pytest itself, which
does not reap), so a killed child can linger as a zombie that ``kill(pid, 0)`` still
calls alive. Every test asserts the child *appeared* before asserting it went away,
so none can pass by the command having failed to start.
"""

from __future__ import annotations

import contextlib
import logging
import pathlib
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from postern import _stdio
from postern.handlers import Process, Stream, to_stdio, to_stdio_of

_HEARTBEAT_STALE_AFTER = 3.0


def _command(heartbeat: pathlib.Path) -> list[str]:
    """``/bin/sh`` reading stdin to EOF, having left a child holding its stdout.

    POSIX shell only: ``exec -a`` is a bashism that dash — Debian's and Ubuntu's
    ``/bin/sh``, and so CI's — rejects outright.
    """
    return [
        '/bin/sh',
        '-c',
        f'while : ; do date +%s > {heartbeat} ; sleep 1 ; done &\nexec cat\n',
    ]


def _beating(heartbeat: pathlib.Path) -> bool:
    """Whether the background child is still running."""
    try:
        return time.time() - heartbeat.stat().st_mtime < _HEARTBEAT_STALE_AFTER
    except OSError:
        return False


def _wait_until(pred: Callable[[], bool], timeout: float = 25.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.2)
    return pred()


@pytest.fixture
def heartbeat(tmp_path: pathlib.Path) -> Iterator[pathlib.Path]:
    """A heartbeat path, asserted stale by the end of the test."""
    path = tmp_path / 'heartbeat'
    yield path
    assert _wait_until(lambda: not _beating(path)), 'a background child of the command outlived the test'


def test_teardown_reaches_the_whole_process_group(heartbeat: pathlib.Path, serve) -> None:
    """A background child of the command must not survive the connection."""
    handler = to_stdio(_command(heartbeat), max_conns=2, grace=1.0)
    with serve(handler, name='g') as hatch, socket.socket(socket.AF_UNIX) as conn:
        conn.connect(hatch.socket_path)
        conn.sendall(b'req\n')
        assert _wait_until(lambda: _beating(heartbeat)), 'the command never started its background child'
        conn.shutdown(socket.SHUT_WR)  # the command exits on EOF; its child does not
        assert _wait_until(lambda: not _beating(heartbeat)), 'teardown reached the command but not its group'


def test_a_child_left_behind_does_not_hold_the_connection_open(heartbeat: pathlib.Path, serve) -> None:
    """A child that inherited the guest's socket must not outlive the command.

    The socket is the command's stdio, so a surviving child holds the *guest's
    connection* open: the guest never reads end-of-stream and the run hangs until its
    timeout. Teardown signals the process group.
    """
    with serve(to_stdio(_command(heartbeat), max_conns=1, grace=1.0), name='p') as hatch:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(25.0)
            conn.connect(hatch.socket_path)
            conn.sendall(b'req\n')
            assert _wait_until(lambda: _beating(heartbeat)), 'the command never started its background child'
            conn.shutdown(socket.SHUT_WR)  # `cat` exits; the background child does not
            # The guest must reach end-of-stream, which needs every inherited copy of
            # this socket closed — the child's included.
            data = b''
            while chunk := conn.recv(65536):
                data += chunk
            assert data == b'req\n'

        # And the slot must come back, so the next dial is served.
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(25.0)
            probe.connect(hatch.socket_path)
            probe.sendall(b'ping\n')
            probe.shutdown(socket.SHUT_WR)
            assert probe.recv(64) == b'ping\n', 'the only slot was never returned'


def test_a_verdict_returned_as_the_launch_ends_is_still_reaped(serve, caplog: pytest.LogCaptureFixture) -> None:
    """A verdict postern cannot use must still be disposed of, not abandoned.

    A chooser that returns once its launch has ended has its verdict refused by the
    bookkeeping, and that path has to reap what it declines: ``max_conns`` bounds
    concurrent commands, not abandoned ones, so a guest reconnecting in a loop would
    otherwise grow the host's process table without bound.
    """
    started: list[Process] = []
    choosing = threading.Event()

    def choose(stream: Stream) -> Process:
        choosing.set()
        # Empty once the launch's end shuts the connection down, which it does after marking the launch ended.
        assert stream.read_preamble(1, 25.0) == b''
        verdict = Process(['sh', '-c', 'exec sleep 30'])
        started.append(verdict)
        return verdict

    hatch = serve(to_stdio_of(choose, max_conns=4, grace=0.5), name='r')
    with caplog.at_level(logging.DEBUG, logger='postern.handlers'), socket.socket(socket.AF_UNIX) as conn:
        conn.connect(hatch.socket_path)  # and send nothing, so the chooser is still reading when the launch ends
        assert choosing.wait(25.0), 'the chooser never ran'
        hatch.close()
    assert started, 'the chooser returned no verdict'
    proc = started[0].proc
    assert proc is not None, 'the command never started'
    assert _wait_until(lambda: not _alive(proc.pid)), f'the refusal abandoned pid {proc.pid}'
    # The refusal, not a teardown of a verdict already tracked: that one logs nothing.
    assert 'the launch ended with a connection in flight on hatch r' in caplog.text


def test_a_verdict_refused_as_the_launch_ends_is_reaped_outside_the_bookkeeping_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Reaping waits up to grace, and the lock is what every other connection's thread and the launch's end take.
    commands = _stdio.Commands(lambda _stream: None, hatch='r', token=b'', grace=0.5)
    locked: list[bool] = []
    for reaper in ('_dispose', '_dispose_all'):
        monkeypatch.setattr(_stdio, reaper, lambda _verdicts, _grace: locked.append(commands._lock.locked()))
    ours, theirs = socket.socketpair()
    with ours, theirs:
        commands.stop([ours])
        with pytest.raises(ConnectionAbortedError, match='the launch has ended'):
            commands._track(ours, None)
    assert locked == [False, False]


def _alive(pid: int) -> bool:
    """Whether ``pid`` is a live (non-zombie) process."""
    stat = pathlib.Path(f'/proc/{pid}/stat')
    if pathlib.Path('/proc/self/stat').exists():
        try:
            return stat.read_text().rpartition(')')[2].split()[0] != 'Z'
        except OSError:
            return False
    out = subprocess.run(
        ['ps', '-o', 'state=', '-p', str(pid)], capture_output=True, text=True, check=False
    ).stdout.strip()
    return bool(out) and not out.startswith('Z')


def test_process_refuses_pipes() -> None:
    """The connection must be the command's stdio; a pipe would go unread."""
    proc = subprocess.Popen(
        [sys.executable, '-c', 'import time; time.sleep(300)'],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        with pytest.raises(ValueError, match=r'requires the connection as the command'):
            Process.from_popen(proc)
    finally:
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait(timeout=30)


def _launch_threads(hatch: str) -> list[str]:
    """The names of the live threads accepting and serving connections on the hatch named ``hatch``."""
    return [thread.name for thread in threading.enumerate() if thread.name.startswith(f'postern-{hatch}-')]


def test_ending_the_launch_tears_down_an_in_flight_splice(heartbeat: pathlib.Path, serve) -> None:
    """Ending a launch must release what is in flight, not merely stop accepting."""
    hatch = serve(to_stdio(_command(heartbeat), max_conns=2, grace=1.0), name='c')
    with socket.socket(socket.AF_UNIX) as conn:
        conn.connect(hatch.socket_path)
        conn.sendall(b'req\n')
        assert _wait_until(lambda: _beating(heartbeat)), 'the command never started its background child'
        assert _launch_threads('c'), 'the launch has no threads to be left behind'
        hatch.close()
        # The accept thread waits in poll(), which closing the listener does not wake; the control
        # connection's hang-up does. close() waits for it and for the connection's thread.
        assert not _launch_threads('c')
        assert _wait_until(lambda: not _beating(heartbeat)), 'ending the launch left a subprocess running'


_IGNORES_SIGTERM = [
    sys.executable,
    '-c',
    'import signal, sys, time\n'
    'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
    'sys.stdout.write("up\\n")\n'
    'sys.stdout.flush()\n'
    'time.sleep(300)\n',
]


def test_ending_the_launch_gives_its_commands_one_grace_between_them(serve) -> None:
    """The guest decides how many commands run, so ending a launch must not wait ``grace`` for each."""
    hatch = serve(to_stdio(_IGNORES_SIGTERM, max_conns=4, grace=1.0), name='p')
    with contextlib.ExitStack() as conns:
        for _ in range(4):
            conn = conns.enter_context(socket.socket(socket.AF_UNIX))
            conn.settimeout(25.0)
            conn.connect(hatch.socket_path)
            assert conn.recv(3) == b'up\n', 'the command never came to ignore SIGTERM'
        began = time.monotonic()
        hatch.close()
        elapsed = time.monotonic() - began
    assert not _launch_threads('p')
    assert elapsed >= 1.0, f'the commands were not given their grace: ended in {elapsed:.2f} s'
    assert elapsed < 3.0, f'four commands at a grace of 1 s took {elapsed:.2f} s to end'


@pytest.mark.skipif(
    sys.platform != 'linux', reason='glibc registers fork handlers, and subprocess uses vfork, on Linux'
)
def test_starting_a_command_runs_no_fork_handler_in_the_controller() -> None:
    """A fork of a threaded controller runs every ``pthread_atfork`` handler; the spawn of a command must not be one.

    In a subprocess: a fork handler cannot be unregistered.
    """
    src = str(pathlib.Path(__file__).resolve().parent.parent / 'src')
    script = (
        f'import sys; sys.path.insert(0, {src!r})\n'
        'import ctypes, os, socket, tempfile\n'
        'from postern.handlers import handing, to_stdio\n'
        'handler = ctypes.CFUNCTYPE(None)\n'
        'forks = []\n'
        'before_fork = handler(lambda: forks.append(1))\n'
        'register = ctypes.CDLL(None).__register_atfork\n'
        'register.argtypes = [handler, handler, handler, ctypes.c_void_p]\n'
        'register(before_fork, handler(0), handler(0), None)\n'
        'with tempfile.TemporaryDirectory(prefix="postern-") as directory:\n'
        '    path = os.path.join(directory, "x.sock")\n'
        '    listener = socket.socket(socket.AF_UNIX)\n'
        '    listener.bind(path)\n'
        '    listener.listen()\n'
        '    with handing(to_stdio(["cat"]), listener, name="x"), socket.socket(socket.AF_UNIX) as client:\n'
        '        client.connect(path)\n'
        '        client.sendall(b"req\\n")\n'
        '        assert client.recv(4) == b"req\\n"\n'
        'served = len(forks)\n'
        'os.waitpid(os.fork() or os._exit(0), 0)\n'
        'print(served, len(forks))\n'
    )
    out = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, timeout=60, check=False)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split() == ['0', '1'], 'the command was started with a fork, or the handler never fires'


def test_ending_a_launch_hangs_up_on_its_handler_though_a_forked_child_holds_the_descriptors() -> None:
    """A fork copies every descriptor, and a socket closed in the controller stays open while the child lives."""
    src = str(pathlib.Path(__file__).resolve().parent.parent / 'src')
    script = (
        f'import sys; sys.path.insert(0, {src!r})\n'
        'import os, socket, tempfile, time\n'
        'from postern.handlers import handing, on_thread\n'
        'with tempfile.TemporaryDirectory(prefix="postern-") as directory:\n'
        '    listener = socket.socket(socket.AF_UNIX)\n'
        '    listener.bind(os.path.join(directory, "x.sock"))\n'
        '    listener.listen()\n'
        '    launch = handing(on_thread(lambda connection, token: None), listener, name="x")\n'
        '    launch.__enter__()\n'
        '    waiting, done = os.pipe()\n'
        '    child = os.fork()\n'
        '    if child == 0:\n'
        '        os.close(done)\n'
        '        os.read(waiting, 1)  # holds what it inherited until the controller has ended the launch\n'
        '        os._exit(0)\n'
        '    os.close(waiting)\n'
        '    began = time.monotonic()\n'
        '    launch.__exit__(None, None, None)\n'
        '    print(time.monotonic() - began < 2.0)\n'
        '    os.close(done)\n'
        '    os.waitpid(child, 0)\n'
    )
    out = subprocess.run(
        [sys.executable, '-W', 'ignore::DeprecationWarning', '-c', script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == 'True', f'ending the launch waited out its threads: {out.stderr}'


def test_a_launch_nobody_ended_does_not_keep_the_controller_from_exiting() -> None:
    """The threads accepting and serving a launch's connections are daemons: only ending the launch waits for them."""
    src = str(pathlib.Path(__file__).resolve().parent.parent / 'src')
    script = (
        f'import sys; sys.path.insert(0, {src!r})\n'
        'import os, socket, tempfile, threading, time\n'
        'from postern.handlers import handing, to_stdio\n'
        # A directory of its own, short: pytest's tmp_path can outgrow a sockaddr_un.
        'with tempfile.TemporaryDirectory(prefix="postern-") as directory:\n'
        '    path = os.path.join(directory, "x.sock")\n'
        '    listener = socket.socket(socket.AF_UNIX)\n'
        '    listener.bind(path)\n'
        '    listener.listen()\n'
        '    launch = handing(to_stdio(["cat"]), listener, name="x")\n'
        '    launch.__enter__()\n'
        '    client = socket.socket(socket.AF_UNIX)\n'
        '    client.connect(path)\n'
        '    client.sendall(b"req\\n")\n'
        '    assert client.recv(4) == b"req\\n"\n'
        '    names = sorted(thread.name for thread in threading.enumerate() if thread.name.startswith("postern-x-"))\n'
        '    assert names == ["postern-x-accept", "postern-x-conn"], names\n'
    )
    proc = subprocess.Popen([sys.executable, '-c', script])
    try:
        assert proc.wait(timeout=30) == 0, 'the controller did not exit cleanly'
    except subprocess.TimeoutExpired:
        proc.kill()
        pytest.fail('a launch nobody ended kept the controller from exiting')
