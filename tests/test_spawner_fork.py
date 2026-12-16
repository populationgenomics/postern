"""A process that forks after it has launched: the child can launch for itself.

No bubblewrap needed: the spawning thread is given plain callables. Each case runs
in a subprocess, since forking pytest itself would fork every fixture with it.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

_SRC = str(pathlib.Path(__file__).resolve().parent.parent / 'src')

# Forks at the worst moment: the spawner's lock held, as by another thread part-way through a launch, and a
# spawn still queued behind one that is running. Prints the child's exit status and what the parent ran.
_FORK_MID_LAUNCH = f"""
import os, sys, threading, time
sys.path.insert(0, {_SRC!r})
from postern import _sandbox

spawner = _sandbox._spawner
ran = []
running, release = threading.Event(), threading.Event()

def hold():
    running.set()
    release.wait()

def discard(_result):
    pass

holding = threading.Thread(target=spawner.call, args=(hold, discard))
holding.start()
running.wait()
queued = threading.Thread(target=spawner.call, args=(lambda: ran.append('queued in the parent'), discard))
queued.start()
while spawner._queue.qsize() < 1:
    time.sleep(0.01)
spawner._lock.acquire()

pid = os.fork()
if pid == 0:
    answer = spawner.call(lambda: 'spawned in the child', discard)
    os._exit(0 if answer == 'spawned in the child' and ran == [] else 1)

spawner._lock.release()
deadline = time.monotonic() + 20
status = None
while status is None and time.monotonic() < deadline:
    done, raw = os.waitpid(pid, os.WNOHANG)
    if done:
        status = os.waitstatus_to_exitcode(raw)
    else:
        time.sleep(0.05)
if status is None:
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    status = 'hung'
release.set()
holding.join()
queued.join()
print(status, ran)
"""


def test_a_child_forked_part_way_through_a_launch_spawns_for_itself_and_runs_none_of_the_parents() -> None:
    out = subprocess.run(
        [sys.executable, '-W', 'ignore::DeprecationWarning', '-c', _FORK_MID_LAUNCH],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    # 'hung': the child waited on a lock nothing there could release. 1: it ran the parent's queued spawn.
    assert out.stdout.strip() == "0 ['queued in the parent']"
