"""The serving lifecycle that `GrpcHatch` and `StreamHatch` share.

A hatch is idle until its first ``start``, serves until ``close``, and is closed
for good afterwards. A launch starts its hatches on the thread that launches, and
a worker closes them from whichever thread tears down, so the two calls can meet.
Each hatch makes every change of stage with one lock held:

* An idle hatch has bound nothing, so closing it leaves nothing to release.
* ``start`` moves an idle hatch to serving as one step. A second ``start`` that
  arrives meanwhile waits for it and then finds the hatch serving.
* ``close`` waits for a ``start`` in flight and then stops what it started. Only
  the first ``close`` tears down. One that arrives meanwhile waits for it, so
  nothing serves once any ``close`` has returned.
* ``start`` on a closed hatch raises ``RuntimeError``, so a launch that reaches a
  closed hatch fails before bwrap is spawned.
"""

from __future__ import annotations

import enum


class Stage(enum.Enum):
    """Where a hatch is in its life. A stage is never returned to."""

    IDLE = 'idle'
    SERVING = 'serving'
    CLOSED = 'closed'


def closed(hatch: object) -> RuntimeError:
    """The error of a call that needs ``hatch`` open, made once it is closed."""
    return RuntimeError(f'this {type(hatch).__name__} is closed; close() is terminal, so construct a new one')
