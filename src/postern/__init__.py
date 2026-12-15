"""postern — untrusted code in a sealed sandbox with one typed doorway.

Run untrusted Python in an OS-isolated `Sandbox` (bubblewrap: empty network
namespace, surgical filesystem, dropped capabilities, seccomp) whose *only*
interface to the outside is a hatch. `postern.grpc.GrpcHatch` exposes host gRPC
methods gated by an allowlist; `postern.unix.UnixSocketHatch` exposes one raw byte
stream per resource, and `postern.tcp.TcpSocketHatch` a TCP port on the guest's
loopback, each served by a handler from `postern.handlers`. The security
boundary is what the hatch exposes, not a coarse permission flag.

    from postern import Sandbox, SandboxProfile
    from postern.grpc import GrpcHatch
    import greeter_pb2_grpc

    hatch = GrpcHatch(allowlist={'/greeter.Greeter/SayHello'})
    hatch.add_servicer(greeter_pb2_grpc.add_GreeterServicer_to_server, MyGreeter())

    profile = SandboxProfile.with_venv('/opt/analysis-env')   # pandas, grpcio, stubs
    Sandbox(profile, hatch=hatch).run_python(guest_code)

The bare `Sandbox` has no third-party dependencies and no cloud dependency — it
is a Linux + bubblewrap primitive. The gRPC hatch lives behind the ``grpc``
extra; the socket hatches are stdlib-only.

Logging: every module logs to ``logging.getLogger('postern.<module>')``. This
package attaches a `logging.NullHandler` to ``postern`` and does nothing else —
no handler, no level, no format. Configuring the sink is the application's job.
``postern.grpc``'s allowlist denials and a handler that raises on a connection are logged at
``WARNING``; everything a well-behaved guest can drive is ``DEBUG``.
"""

from __future__ import annotations

import importlib.metadata
import logging

from postern._process import AsyncProcess, Process, ProcResult
from postern._sandbox import IsolationError, Sandbox, SandboxProfile, available
from postern._workspace import (
    Workspace,
    WorkspaceError,
    WorkspacePath,
    WorkspaceReport,
    reference_closed_filter,
)

# A library attaches no handler of its own. Without this, a host that configures
# no logging at all gets `logging.lastResort`, which prints WARNING and above to
# stderr — a library deciding on the application's behalf that a record is worth
# a line. Guarded so a re-import cannot stack a second one.
_root = logging.getLogger(__name__)
if not any(isinstance(h, logging.NullHandler) for h in _root.handlers):
    _root.addHandler(logging.NullHandler())

try:
    __version__ = importlib.metadata.version('postern')
except importlib.metadata.PackageNotFoundError:
    # Running from a source tree without an install.
    __version__ = '0.0.0+unknown'

__all__ = [
    'AsyncProcess',
    'IsolationError',
    'ProcResult',
    'Process',
    'Sandbox',
    'SandboxProfile',
    'Workspace',
    'WorkspaceError',
    'WorkspacePath',
    'WorkspaceReport',
    '__version__',
    'available',
    'reference_closed_filter',
]
