"""Unix socket hatch regressions, grouped by cause: teardown, lifecycle, names, the connector, disposition."""

from __future__ import annotations

import contextlib
import errno
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Sequence

import pytest

from postern import Sandbox, SandboxProfile, _stdio
from postern._sandbox import GUEST_CONNECT
from postern.handlers import Handoff, Process, Stream, to_stdio, to_stdio_of
from postern.unix import UnixSocketHatch, git_url

_MIB = 1 << 20


def _wait_until(pred, timeout: float = 20.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


def _is_zombie(pid: int) -> bool:
    """Whether ``pid`` is an unreaped zombie — without reaping it.

    Avoids ``Popen.poll()``/``wait()``: those *are* the reap, so a test that calls
    them cannot observe the leak it is looking for.
    """
    if pathlib.Path('/proc/self/stat').exists():  # Linux: absent pid == fully gone
        try:
            return pathlib.Path(f'/proc/{pid}/stat').read_text().rpartition(')')[2].split()[0] == 'Z'
        except (OSError, IndexError):
            return False
    out = subprocess.run(
        ['ps', '-o', 'state=', '-p', str(pid)], capture_output=True, text=True, check=False
    ).stdout.strip()
    return out.startswith('Z')


def _dial(socket_path: str, timeout: float = 20.0) -> socket.socket:
    """A connection to the hatch at ``socket_path``, as its guest makes one; the caller closes it."""
    conn = socket.socket(socket.AF_UNIX)
    try:
        conn.settimeout(timeout)
        conn.connect(socket_path)
    except BaseException:
        conn.close()
        raise
    return conn


# --------------------------------------------------------------------------- #
# Teardown ownership                                                           #
# --------------------------------------------------------------------------- #
def test_response_survives_a_command_that_closes_stdin_first(serve, tmp_path: pathlib.Path) -> None:
    """A command that closes stdin and then writes must still deliver everything.

    The shape: a request/response filter, ``head``, an ``upload-pack`` exiting while
    the client still writes.
    """
    big = tmp_path / 'big'
    big.write_bytes(b'A' * (4 * _MIB))
    argv = ['sh', '-c', f'exec 0</dev/null; exec cat {big}']
    hatch = serve(to_stdio(argv, grace=2.0), name='t')
    stop = threading.Event()
    got = 0
    with _dial(hatch.socket_path) as conn:

        def flood() -> None:
            buf = b'x' * 65536
            while not stop.is_set():
                try:
                    conn.sendall(buf)
                except OSError:
                    return

        threading.Thread(target=flood, daemon=True).start()
        with contextlib.suppress(OSError):
            while chunk := conn.recv(65536):
                got += len(chunk)
        stop.set()
    assert got == 4 * _MIB, f'guest received {got} of {4 * _MIB} bytes'


def test_no_signal_is_ever_sent_to_an_already_reaped_group(serve, monkeypatch: pytest.MonkeyPatch) -> None:
    """A group may only be signalled while we still hold the leader's pid.

    A group id is valid only while that pid is allocated, so a signal sent after the
    reap can land on a recycled pid — plausibly another connection's command, since
    every verdict mints a session leader. The group *is* signalled on the normal
    path; what must never happen is signalling after the reap, so the observation
    here is the leader's ``returncode`` at the moment of each ``killpg``.
    """
    seen: list[tuple[int, int, int | None]] = []
    verdicts: list[Process] = []
    real_killpg = os.killpg

    def spy(pgid: int, sig: int) -> None:
        live = verdicts[0].proc if verdicts else None
        seen.append((pgid, sig, live.returncode if live is not None else None))
        real_killpg(pgid, sig)

    def choose(_stream: Stream) -> Process:
        verdict = Process(['cat'])
        verdicts.append(verdict)
        return verdict

    monkeypatch.setattr(os, 'killpg', spy)
    # Ended inside the block, so the spy also sees whatever ending the launch signals.
    with serve(to_stdio_of(choose, grace=1.0), name='k') as hatch:
        with _dial(hatch.socket_path) as conn:
            conn.sendall(b'ping\n')
            assert conn.recv(64) == b'ping\n'
            conn.shutdown(socket.SHUT_WR)
            with contextlib.suppress(OSError):
                while conn.recv(65536):
                    pass
        assert _wait_until(lambda: bool(seen), timeout=15), 'the group was never collected'
    after_reap = [entry for entry in seen if entry[2] is not None]
    assert not after_reap, f'signal sent after the leader was reaped: {after_reap}'


# --------------------------------------------------------------------------- #
# Lifecycle                                                                    #
# --------------------------------------------------------------------------- #
def test_grace_zero_still_reaps(serve, monkeypatch: pytest.MonkeyPatch) -> None:
    """``grace=0.0`` must still reap.

    ``wait(timeout=0.0)`` is a single ``WNOHANG`` poll that necessarily loses the
    race against the signal it just sent, which is why the final ``wait()`` is
    untimed.

    Driven by ending the launch rather than by disconnecting: a command that writes
    nothing and ignores stdin EOF holds its slot by design (there is no
    per-connection lifetime cap), so ending the launch is what makes the reap run.
    """
    verdicts: list[Process] = []

    def choose(_stream: Stream) -> Process:
        verdict = Process([sys.executable, '-c', 'import time; time.sleep(300)'])
        verdicts.append(verdict)
        return verdict

    graces: list[float] = []
    real_reap = _stdio._reap_all

    def spy(commands: Sequence[tuple[subprocess.Popen[bytes], int | None]], grace: float) -> None:
        graces.append(grace)
        real_reap(commands, grace)

    monkeypatch.setattr(_stdio, '_reap_all', spy)
    hatch = serve(to_stdio_of(choose, max_conns=6, grace=0.0), name='z')
    with contextlib.ExitStack() as conns:
        try:
            for _ in range(6):
                conns.enter_context(_dial(hatch.socket_path))
            assert _wait_until(lambda: sum(v.proc is not None for v in verdicts) == 6), (
                f'only {sum(v.proc is not None for v in verdicts)} of 6 connections were served'
            )
        finally:
            hatch.close()
    # The reap must have run at the handler's grace, not at the contract-rejection
    # budget; without this the test can pass vacuously.
    assert graces, 'no reap ran at all'
    assert all(g == 0.0 for g in graces), f'grace=0.0 never reached _reap_all: {graces}'
    pids = [v.proc.pid for v in verdicts if v.proc is not None]
    assert _wait_until(lambda: not [pid for pid in pids if _is_zombie(pid)], timeout=30), (
        f'unreaped zombies at grace=0.0: {[pid for pid in pids if _is_zombie(pid)]}'
    )


def test_process_contract_rejection_reaps_the_group() -> None:
    """The reject path must collect what it refuses, group included."""
    proc = subprocess.Popen(
        [sys.executable, '-c', 'import time; time.sleep(300)'],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        start_new_session=True,
    )
    with pytest.raises(ValueError, match=r'requires the connection as the command'):
        Process.from_popen(proc)
    pid = proc.pid
    assert _wait_until(lambda: not _is_zombie(pid), timeout=15), f'rejected Popen left a zombie: {pid}'
    assert proc.poll() is not None, 'rejected Popen was never waited'


def test_transient_accept_errors_do_not_retire_the_hatch(serve, monkeypatch: pytest.MonkeyPatch) -> None:
    """EMFILE from the controller must not leave the hatch permanently deaf.

    An accept loop that returned on it would leave the launch's listener open and
    unserved, so every later dial would wait in the backlog for good.
    """
    handoffs: list[Handoff] = []
    serving = to_stdio(['cat'], max_conns=2, grace=0.5)

    def handler(handoff: Handoff) -> None:
        handoffs.append(handoff)
        serving(handoff)

    hatch = serve(handler, name='a')
    listener = handoffs[0].listener
    real_accept = socket.socket.accept
    failures = {'left': 3}

    def flaky(self):
        if failures['left'] > 0 and self is listener:
            failures['left'] -= 1
            raise OSError(errno.EMFILE, 'Too many open files')
        return real_accept(self)

    monkeypatch.setattr(socket.socket, 'accept', flaky)
    # The accept loop polls the listener and calls accept() only once a dial waits there.
    _dial(hatch.socket_path).close()
    assert _wait_until(lambda: failures['left'] == 0, timeout=15), 'accept() was never retried'
    monkeypatch.undo()
    with _dial(hatch.socket_path) as conn:
        conn.sendall(b'alive\n')
        assert conn.recv(64) == b'alive\n', 'the hatch never recovered from a transient accept error'


# --------------------------------------------------------------------------- #
# to_stdio contract                                                            #
# --------------------------------------------------------------------------- #
def test_stderr_pipe_is_refused() -> None:
    with pytest.raises(ValueError, match=r'stderr=subprocess\.PIPE is not supported'):
        to_stdio(['cat'], stderr=subprocess.PIPE)


# --------------------------------------------------------------------------- #
# git_url / constants                                                          #
# --------------------------------------------------------------------------- #
def test_git_url_takes_its_interpreter_from_the_profile() -> None:
    profile = SandboxProfile.with_venv('/opt/venv')
    assert git_url('repo', profile=profile) == f'ext::/opt/venv/bin/python {GUEST_CONNECT} /run/postern/repo.sock'
    assert git_url('repo', profile=profile, python='/other/py').startswith('ext::/other/py ')


def test_the_connector_path_has_one_definition() -> None:
    """`unix.py` must not keep its own copy of the guest connector path."""
    source = (pathlib.Path(__file__).resolve().parent.parent / 'src' / 'postern' / 'unix.py').read_text()
    assert '/run/postern/connect.py' not in source, 'unix.py redefines GUEST_CONNECT'
    assert git_url('x').split()[1] == GUEST_CONNECT


# --------------------------------------------------------------------------- #
# Collision checking                                                           #
# --------------------------------------------------------------------------- #
# Never bound, never created: the wiring only formats them into bwrap binds.
_FAKE_A = '/nonexistent/postern-test/a.sock'
_FAKE_B = '/nonexistent/postern-test/b.sock'
_FAKE_C = '/nonexistent/postern-test/c.sock'


class _UnnamedHatch:
    """A hatch that serves each launch itself and has no name, as a `postern.grpc.GrpcHatch` is."""

    def serving(self, socket_path: str, launch_token: bytes) -> contextlib.AbstractContextManager[object]:
        raise AssertionError(f'served {launch_token!r} at {socket_path}, but nothing here launches')


def _hatch(name: str | None) -> _UnnamedHatch | UnixSocketHatch:
    return _UnnamedHatch() if name is None else UnixSocketHatch(name, to_stdio(['cat']))


@pytest.mark.parametrize(
    ('names', 'expected'),
    [
        ((None, 'hatch'), 'guest socket paths'),
        (('repo', 'REPO'), 'guest environment variables'),
    ],
)
def test_colliding_hatches_are_refused(names: tuple[str | None, ...], expected: str) -> None:
    with pytest.raises(ValueError, match=expected):
        Sandbox(SandboxProfile(), hatch=[_hatch(name) for name in names])


def test_a_legitimate_hatch_set_is_still_accepted() -> None:
    hatches = [_hatch(None), _hatch('x'), _hatch('y')]
    with Sandbox(SandboxProfile(), hatch=hatches) as sandbox:
        _binds, env = sandbox._hatch_wiring(list(zip(hatches, (_FAKE_A, _FAKE_B, _FAKE_C), strict=True)))
    assert env == {
        'POSTERN_HATCH': '/run/postern/hatch.sock',
        'POSTERN_HATCH_X': '/run/postern/x.sock',
        'POSTERN_HATCH_Y': '/run/postern/y.sock',
        'POSTERN_CONNECT': GUEST_CONNECT,
    }


# --------------------------------------------------------------------------- #
# The connector                                                                #
# --------------------------------------------------------------------------- #
_CONNECTOR = str(pathlib.Path(__file__).resolve().parent.parent / 'src' / 'postern' / '_stream_connect.py')


def test_connector_moves_bulk_bytes_both_ways(serve) -> None:
    """Full duplex through the connector the sandbox actually binds in.

    ``test_large_payload_streams_without_a_ceiling`` passes with a two-threaded
    client of its own, so it says nothing about the connector.
    """
    # 64 MiB, not 8: the deadlock needs enough in flight to fill the socket
    # buffers, both pipe buffers and the command's own queue. 8 MiB clears on a
    # container with generous buffers even on the blocking connector.
    payload = 64 * _MIB
    hatch = serve(to_stdio(['cat'], grace=3.0), name='d')
    proc = subprocess.Popen(
        [sys.executable, _CONNECTOR, hatch.socket_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    got = bytearray()

    def read() -> None:
        with contextlib.suppress(OSError):
            assert proc.stdout is not None
            while chunk := proc.stdout.read(65536):
                got.extend(chunk)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()

    def write() -> None:
        # In chunks, not one giant write: the wedge needs the writer to keep
        # coming back for more while every buffer in the cycle is already full.
        with contextlib.suppress(OSError):
            assert proc.stdin is not None
            block = b'Q' * 65536
            for _ in range(payload // 65536):
                proc.stdin.write(block)
            proc.stdin.flush()
            proc.stdin.close()

    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    writer.join(60)
    reader.join(60)
    proc.kill()
    proc.wait(30)
    assert len(got) == payload, f'{len(got)} of {payload} bytes echoed'


def test_connector_works_when_stdin_is_not_a_pipe(serve) -> None:
    """``epoll_ctl`` rejects regular files and ``/dev/null`` with EPERM.

    The sandbox gives entrypoints ``stdin=DEVNULL``, so an in-guest invocation
    inherits it.
    """
    hatch = serve(to_stdio(['sh', '-c', 'echo HELLO'], grace=2.0), name='n')
    with open(os.devnull) as devnull:
        done = subprocess.run(
            [sys.executable, _CONNECTOR, hatch.socket_path],
            stdin=devnull,
            capture_output=True,
            timeout=60,
            check=False,
        )
    assert done.stdout == b'HELLO\n', f'rc={done.returncode} stdout={done.stdout!r} stderr={done.stderr!r}'


def test_connector_reports_a_failure_rather_than_exiting_zero(tmp_path: pathlib.Path) -> None:
    done = subprocess.run(
        [sys.executable, _CONNECTOR, str(tmp_path / 'nothing-here.sock')],
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode != 0
    assert b'cannot reach the hatch' in done.stderr


# --------------------------------------------------------------------------- #
# Disposition: what the kernel says, since nothing copies                      #
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(sys.platform != 'linux', reason='AF_UNIX close only resets the peer on Linux')
def test_the_kernel_propagates_the_commands_disposition(serve) -> None:
    """EOF when the command finished, a reset when it died mid-request.

    The reason the `Process` path does not drain: for a stream with no framing of its
    own this is the only failure signal there is.
    """

    def outcome(argv: list[str], payload: bytes, *, half_close: bool) -> str:
        with serve(to_stdio(argv, grace=1.0), name='d') as hatch, _dial(hatch.socket_path) as conn:
            with contextlib.suppress(OSError):
                conn.sendall(payload)
                if half_close:
                    conn.shutdown(socket.SHUT_WR)
            try:
                while conn.recv(65536):
                    pass
            except ConnectionResetError:
                return 'reset'
            except OSError:
                return 'error'
            return 'eof'

    assert outcome(['sh', '-c', 'cat >/dev/null; echo done'], b'x' * 4096, half_close=True) == 'eof'
    # A megabyte the command never reads: the remainder is still queued when its
    # last descriptor closes, which is precisely what the guest needs to be told.
    assert outcome(['sh', '-c', 'echo partial; exit 0'], b'x' * (1 << 20), half_close=False) == 'reset'
    died = ['sh', '-c', 'head -c 100 >/dev/null; echo hi; exit 1']
    assert outcome(died, b'x' * (1 << 20), half_close=False) == 'reset'
