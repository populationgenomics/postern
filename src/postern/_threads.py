"""Waiting, for a bounded time, for the threads a launch started."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterable


def outliving(threads: Iterable[threading.Thread], deadline: float) -> int:
    """Wait until ``deadline`` for ``threads`` to end, and count those that have not.

    The calling thread is left out: code that ends its own launch from one of the
    launch's threads cannot wait for itself.

    Args:
        threads: Started threads.
        deadline: A `time.monotonic` time.
    """
    others = [thread for thread in tuple(threads) if thread is not threading.current_thread()]
    for thread in others:
        thread.join(max(0.0, deadline - time.monotonic()))
    return sum(thread.is_alive() for thread in others)
