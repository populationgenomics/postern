"""The launch path: posix_spawn, postern-launch, and what reaches bwrap and the guest."""

from __future__ import annotations

import ast
import contextlib
import json
import os
import pathlib
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator

import pytest

import postern
from postern import IsolationError, Sandbox, SandboxProfile, _process, _sandbox, available, build_init, handlers
from postern.unix import UnixSocketHatch

pytestmark = pytest.mark.skipif(not available(), reason='requires Linux + bubblewrap')
requires_root = pytest.mark.skipif(os.geteuid() != 0, reason='a uid drop needs root')

_LIST_FDS = 'import os; print(sorted(int(fd) for fd in os.listdir("/proc/self/fd")))'


def _launcher(
    *args: str, pass_fds: tuple[int, ...] = (), launcher: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [launcher or str(_sandbox._PACKAGED_LAUNCH), *args],
        capture_output=True,
        text=True,
        check=False,
        pass_fds=pass_fds,
    )


@pytest.fixture(scope='module')
def proc_fallback_launcher(tmp_path_factory: pytest.TempPathFactory) -> str:
    """A launcher built to find close_range unavailable, as before Linux 5.9 or under an old seccomp profile."""
    cc = f'{os.environ.get("CC") or "cc"} -DPOSTERN_TEST_NO_CLOSE_RANGE'
    output = tmp_path_factory.mktemp('fallback') / 'postern-launch'
    return str(build_init.compile_binary(build_init.LAUNCH_SOURCE, output, version=postern.__version__, cc=cc))


@pytest.fixture
def reachable_init(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """The init every launch here uses, where a bwrap at another uid can reach it: pytest's temp root is 0700."""
    directory = pathlib.Path(tempfile.mkdtemp())
    try:
        directory.chmod(0o755)
        init = directory / 'postern-init'
        shutil.copy(_sandbox._PACKAGED_INIT, init)
        monkeypatch.setattr(_sandbox, '_PACKAGED_INIT', init)
        yield str(init)
    finally:
        shutil.rmtree(directory)


def test_launcher_reports_its_version():
    result = _launcher('--version')
    assert (result.returncode, result.stdout.strip()) == (0, postern.__version__)


@pytest.mark.parametrize(
    'args',
    [
        [],
        ['--close-from', '3'],
        ['--close-from', '3', '--'],
        ['--', '/bin/true'],
        ['--close-from', '2', '--', '/bin/true'],
        ['--close-from', '3', '--gid', '65534', '--', '/bin/true'],
        ['--close-from', '3', '--uid', '0', '--', '/bin/true'],
        ['--close-from', '3', '--uid', '-1', '--', '/bin/true'],
        ['--close-from', '3', '--uid', '4294967295', '--', '/bin/true'],
        ['--close-from', '3', '--uid', '12x', '--', '/bin/true'],
        ['--close-from', '3', '--bogus', '1', '--', '/bin/true'],
    ],
)
def test_launcher_refuses_a_malformed_command_line(args):
    # Never runs the program: a gid alone would leave root's uid, a close below 3 bwrap's stdio.
    result = _launcher(*args)
    assert result.returncode == 125, result.stderr
    assert 'usage' in result.stderr


def test_launcher_reports_a_failed_exec_as_its_own_status():
    read, write = os.pipe()
    try:
        try:
            os.dup2(write, 40)
            result = _launcher('--close-from', '41', '--error-fd', '40', '--', '/nonexistent', pass_fds=(40,))
        finally:
            os.close(write)
            with contextlib.suppress(OSError):
                os.close(40)
        report = os.read(read, 4096)
    finally:
        os.close(read)
    assert result.returncode == 125
    assert 'postern-launch: /nonexistent' in result.stderr
    assert json.loads(report) == {'postern-launch': '/nonexistent: No such file or directory'}


def test_a_launcher_failure_raises_rather_than_reading_as_the_commands_status(monkeypatch):
    monkeypatch.setattr(_sandbox.shutil, 'which', lambda *_args, **_kwargs: '/nonexistent/bwrap')
    with pytest.raises(IsolationError, match='postern-launch: /nonexistent/bwrap: No such file'):
        Sandbox().run(['true'])


def test_a_foreign_reaper_is_named_rather_than_read_as_success(child_prelude):
    script = child_prelude + (
        'import signal\n'
        'from postern import Sandbox\n'
        'signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n'
        'try:\n'
        '    Sandbox().run(["true"])\n'
        'except ChildProcessError as exc:\n'
        '    print(exc)\n'
    )
    controller = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, check=False)
    assert 'was reaped by something else in this process' in controller.stdout, controller.stderr


@pytest.mark.parametrize(
    ('version', 'refused'),
    [
        ('glibc 2.17', True),
        ('glibc 2.20-2014.11', True),
        ('glibc 2.24', False),
        ('glibc 2.36', False),
    ],
)
def test_a_glibc_whose_posix_spawn_forks_is_refused(monkeypatch, version, refused):
    monkeypatch.setattr(_sandbox.os, 'confstr', lambda _name: version)
    if refused:
        with pytest.raises(IsolationError, match='forks inside posix_spawn'):
            _sandbox._require_spawn_without_fork()
    else:
        _sandbox._require_spawn_without_fork()


@pytest.mark.parametrize('variant', ['close_range', '/proc/self/fd'])
def test_launcher_closes_every_descriptor_from_close_from(variant, proc_fallback_launcher):
    launcher = proc_fallback_launcher if variant == '/proc/self/fd' else None
    read, write = os.pipe()
    try:
        os.dup2(read, 40)
        os.dup2(read, 41)
        result = _launcher(
            '--close-from', '41', '--', sys.executable, '-c', _LIST_FDS, pass_fds=(40, 41), launcher=launcher
        )
    finally:
        for fd in (read, write, 40, 41):
            os.close(fd)
    assert result.returncode == 0, result.stderr
    fds = ast.literal_eval(result.stdout)
    assert 40 in fds
    assert 41 not in fds


@requires_root
def test_launcher_drops_to_the_uid_and_gid_with_no_groups():
    code = 'import os; print(os.getresuid(), os.getresgid(), os.getgroups())'
    result = _launcher('--close-from', '3', '--uid', '65534', '--gid', '65533', '--', sys.executable, '-c', code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == '(65534, 65534, 65534) (65533, 65533, 65533) []'


def test_a_stray_inheritable_descriptor_does_not_reach_the_guest():
    # A library's descriptor without O_CLOEXEC: posix_spawn passes it on, the launcher closes it.
    read, write = os.pipe()
    try:
        os.dup2(read, 60)  # inheritable
        result = Sandbox().run_python(_LIST_FDS)
    finally:
        for fd in (read, write, 60):
            os.close(fd)
    assert result.ok, result.stderr
    assert 60 not in ast.literal_eval(result.stdout)


def test_a_launch_from_a_controller_with_no_stdio_still_wires_the_guest(tmp_path, child_prelude):
    # With 0-2 closed, the launch's own pipes and the seccomp file take those numbers,
    # the same ones the guest's stdio must land on.
    report = tmp_path / 'report'
    script = child_prelude + (
        'import os\n'
        'for fd in (0, 1, 2):\n'
        '    os.close(fd)\n'
        'from postern import Sandbox\n'
        'result = Sandbox().run_bash("echo out; echo err >&2; exit 3")\n'
        f'pathlib.Path({str(report)!r}).write_text(repr((result.returncode, result.stdout, result.stderr)))\n'
    )
    subprocess.run([sys.executable, '-c', 'import pathlib\n' + script], check=False)
    assert report.read_text() == repr((3, 'out\n', 'err\n'))


@requires_root
@pytest.mark.usefixtures('reachable_init')
def test_host_uid_runs_bwrap_at_that_uid_with_no_groups():
    with Sandbox(SandboxProfile(host_uid=65534, host_gid=65533)) as sandbox, sandbox.start_bash('sleep 30') as process:
        status = dict(
            line.split(':', 1) for line in pathlib.Path(f'/proc/{process.pid}/status').read_text().splitlines()
        )
    assert status['Uid'].split() == ['65534'] * 4
    assert status['Gid'].split() == ['65533'] * 4
    assert status['Groups'].split() == []


@pytest.mark.parametrize('host_uid', [None, pytest.param(65534, marks=requires_root)], ids=['no-drop', 'uid-drop'])
def test_a_launch_runs_no_atfork_handler(child_prelude, reachable_init, host_uid):
    # A handler that aborts the child of any real fork, as gRPC's can. Popen forks
    # for real when asked for a uid drop; posix_spawn never runs the handler.
    script = child_prelude + (
        'import ctypes, json, os, pathlib\n'
        'from postern import Sandbox, SandboxProfile, _sandbox\n'
        f'_sandbox._PACKAGED_INIT = pathlib.Path({reachable_init!r})\n'
        'libc = ctypes.CDLL(None)\n'
        'libc.__register_atfork.argtypes = [ctypes.c_void_p] * 4\n'
        'libc.__register_atfork(None, None, ctypes.cast(libc.abort, ctypes.c_void_p), None)\n'
        f'result = Sandbox(SandboxProfile(host_uid={host_uid!r})).run(["true"])\n'
        'pid = os.fork()\n'
        'if pid == 0:\n'
        '    os._exit(0)\n'
        'print(json.dumps([result.returncode, result.stderr, os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])]))\n'
    )
    controller = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, check=False)
    assert controller.returncode == 0, controller.stderr
    returncode, stderr, forked = json.loads(controller.stdout)
    assert forked == -6  # the handler is armed: a real fork's child dies of SIGABRT
    assert returncode == 0, stderr


def test_verify_refuses_a_launcher_from_another_postern_version(monkeypatch, tmp_path):
    stale = build_init.compile_binary(build_init.LAUNCH_SOURCE, tmp_path / 'postern-launch', version='0.0.0-stale')
    monkeypatch.setattr(_sandbox, '_PACKAGED_LAUNCH', stale)
    with pytest.raises(IsolationError, match=r'launcher .* was built from postern 0\.0\.0-stale'):
        Sandbox().verify()


def test_launcher_writes_nothing_to_an_error_fd_it_refuses():
    # A malformed flag after --error-fd: the descriptor is not yet known to be one to write to.
    read, write = os.pipe()
    try:
        try:
            os.dup2(write, 40)
            result = _launcher(
                '--close-from', '3', '--error-fd', '40', '--bogus', '1', '--', '/bin/true', pass_fds=(40,)
            )
        finally:
            os.close(write)
            with contextlib.suppress(OSError):
                os.close(40)
        assert os.read(read, 4096) == b''
    finally:
        os.close(read)
    assert result.returncode == 125


def test_a_bwrap_reaped_elsewhere_is_never_waited_for_again(monkeypatch):
    # Once its pid is free it may name another child, whose reap a second waitpid would steal.
    launch = _process.spawn('/bin/true', ['true'], env={})
    os.waitpid(launch.pid, 0)  # the foreign reaper
    real = os.waitpid
    calls = []

    def counting(pid: int, options: int) -> tuple[int, int]:
        calls.append(pid)
        return real(pid, options)

    monkeypatch.setattr(_process.os, 'waitpid', counting)
    try:
        raised = []
        for _ in range(2):
            with pytest.raises(ChildProcessError, match='reaped by something else') as caught:
                launch.wait()
            raised.append(caught.value)
        assert calls == [launch.pid]
        assert raised[0] is not raised[1]  # a shared instance would carry both tracebacks
    finally:
        launch.close_pipes()
        launch.close()


def test_a_bwrap_reaped_before_postern_holds_it_is_named_rather_than_an_isolation_failure(monkeypatch):
    real = _process.pidfd_open

    def reaped_first(pid: int) -> int:
        if pid != os.getpid():  # the init-control check opens one on the controller itself
            os.waitpid(pid, 0)  # the foreign reaper, between posix_spawn and pidfd_open
        return real(pid)

    monkeypatch.setattr(_process, 'pidfd_open', reaped_first)
    with pytest.raises(ChildProcessError, match='reaped by something else'):
        Sandbox().run(['true'])


def test_built_binaries_are_reachable_whatever_the_umask(tmp_path):
    # A bwrap at host_uid must traverse _bin and exec the init: the directory too, not only the files.
    old = os.umask(0o077)
    try:
        built = build_init.compile_binaries(tmp_path / '_bin', version=postern.__version__)
    finally:
        os.umask(old)
    for path in (built, *built.iterdir()):
        assert path.stat().st_mode & 0o7777 == 0o755, path


class _TokenHatch:
    """A hatch served per launch that answers each connection with the launch's token."""

    def __init__(self) -> None:
        self.served_at = ''

    @contextlib.contextmanager
    def serving(self, socket_path: str, launch_token: bytes) -> Iterator[None]:
        self.served_at = socket_path
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(socket_path)
            listener.listen()
            listener.settimeout(0.05)
            ended = threading.Event()
            answering = threading.Thread(target=self._answer, args=(listener, launch_token, ended))
            answering.start()
            try:
                yield
            finally:
                ended.set()
                answering.join()
                os.unlink(socket_path)

    @staticmethod
    def _answer(listener: socket.socket, launch_token: bytes, ended: threading.Event) -> None:
        while not ended.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            with conn:
                conn.sendall(launch_token)


_ASK_THE_HATCH = (
    'import os, socket\n'
    'with socket.socket(socket.AF_UNIX) as conn:\n'
    "    conn.connect(os.environ['POSTERN_HATCH'])\n"
    '    print(conn.recv(64).decode())\n'
)


@pytest.mark.parametrize('host_uid', [None, pytest.param(65534, marks=requires_root)], ids=['no-drop', 'uid-drop'])
@pytest.mark.usefixtures('reachable_init')
def test_a_guest_reaches_a_hatch_served_for_its_launch_on_a_socket_only_its_uid_can_open(host_uid):
    hatch = _TokenHatch()
    guest_host_uid = os.geteuid() if host_uid is None else host_uid
    with (
        Sandbox(SandboxProfile(host_uid=host_uid), hatch=hatch) as sandbox,
        sandbox.start(['python3', '-c', _ASK_THE_HATCH], launch_token=b'launch-7') as process,
    ):
        directory = os.path.dirname(hatch.served_at)
        bound, held = os.stat(hatch.served_at), os.stat(directory)
        result = process.communicate(timeout=30)
    assert result.ok, result.stderr
    assert result.stdout.strip() == 'launch-7'
    assert (bound.st_uid, stat.S_IMODE(bound.st_mode)) == (guest_host_uid, 0o600)
    # Traversable by others only where bwrap, at another uid than the controller, has to traverse it.
    assert (held.st_uid, stat.S_IMODE(held.st_mode)) == (os.geteuid(), 0o700 if host_uid is None else 0o711)
    assert not os.path.exists(directory)


_ASK_THE_NAMED_HATCH = _ASK_THE_HATCH.replace("'POSTERN_HATCH'", "'POSTERN_HATCH_TOKEN'")


@pytest.mark.parametrize('host_uid', [None, pytest.param(65534, marks=requires_root)], ids=['no-drop', 'uid-drop'])
@pytest.mark.usefixtures('reachable_init')
def test_a_guest_reaches_a_unix_socket_hatch_on_a_socket_only_its_uid_can_open(host_uid):
    seen: list[os.stat_result] = []

    def handler(handoff: handlers.Handoff) -> None:
        path = handoff.listener.getsockname()
        seen.extend((os.stat(path), os.stat(os.path.dirname(path))))
        handlers.on_thread(lambda connection, launch_token: connection.sendall(launch_token))(handoff)

    guest_host_uid = os.geteuid() if host_uid is None else host_uid
    with Sandbox(SandboxProfile(host_uid=host_uid), hatch=UnixSocketHatch('token', handler)) as sandbox:
        result = sandbox.run(['python3', '-c', _ASK_THE_NAMED_HATCH], timeout=30, launch_token=b'launch-8')
    assert result.ok, result.stderr
    assert result.stdout.strip() == 'launch-8'
    bound, held = seen
    assert (bound.st_uid, stat.S_IMODE(bound.st_mode)) == (guest_host_uid, 0o600)
    assert (held.st_uid, stat.S_IMODE(held.st_mode)) == (os.geteuid(), 0o700 if host_uid is None else 0o711)
