"""The gRPC escape hatch: the sandbox's typed doorway to the outside.

A `GrpcHatch` serves host-provided `grpc` servicers over the sandbox's Unix
domain socket, gated by a method allowlist — only the exact
``/package.Service/Method`` names you list are reachable; anything else is
`PERMISSION_DENIED`. The servicer runs in the trusted host process; the guest
calls it with the generated stub over ``unix:$POSTERN_HATCH``.

Requires the ``grpc`` extra (``pip install 'postern[grpc]'``). ``import
postern.grpc`` only where you use it; the bare `Sandbox` stays dependency-free.

    from postern import Sandbox, SandboxProfile
    from postern.grpc import GrpcHatch
    import greeter_pb2_grpc

    hatch = GrpcHatch(allowlist={'/greeter.Greeter/SayHello'})
    hatch.add_servicer(greeter_pb2_grpc.add_GreeterServicer_to_server, MyGreeter())
    sandbox = Sandbox(SandboxProfile.with_venv('/opt/env'), hatch=hatch)
    sandbox.run_python(guest_code)   # guest dials unix:$POSTERN_HATCH with the stub
"""

from __future__ import annotations

import contextlib
import logging
import os
import tempfile
import threading
import typing
from collections.abc import Callable, Generator
from concurrent import futures

import grpc

from postern import _lifecycle, _log

log = logging.getLogger(__name__)

# How long close() waits for the server to report that it has stopped. A stop with no
# grace cancels every call and waits for no handler thread, so the report takes
# milliseconds.
_STOP_TIMEOUT = 5.0


class _Allowlist(grpc.ServerInterceptor):
    """Reject any method whose full name is not in the allowlist."""

    def __init__(self, allowed: typing.Iterable[str]) -> None:
        self._allowed = frozenset(allowed)

    def intercept_service(
        self,
        continuation: Callable[[grpc.HandlerCallDetails], grpc.RpcMethodHandler | None],
        handler_call_details: grpc.HandlerCallDetails,
    ) -> grpc.RpcMethodHandler | None:
        method = getattr(handler_call_details, 'method', None)
        if method in self._allowed:
            return continuation(handler_call_details)

        # WARNING, not DEBUG: in correct operation the guest only calls what the
        # host allowlisted, so this is either a misconfigured allowlist or a guest
        # probing the boundary. `method` is guest-controlled — never raw.
        log.warning('hatch denied a method not on the allowlist: %s', _log.Guest(method))

        def deny(_request: object, context: grpc.ServicerContext) -> typing.NoReturn:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, f'{method} is not on the hatch allowlist')

        # A unary handler aborts before any message flows. A denied *streaming*
        # method may surface a cardinality mismatch client-side; it is still refused.
        return grpc.unary_unary_rpc_method_handler(deny)


class GrpcHatch:
    """Serve allowlisted `grpc` servicers over the sandbox's UDS.

    :meth:`start`, :meth:`accepting` and :meth:`close` are safe from any thread, and
    follow the lifecycle in `postern._lifecycle`: the socket is bound by the first
    ``start``, and ``close`` is terminal.
    """

    def __init__(
        self,
        allowlist: typing.Iterable[str],
        *,
        socket_path: str | os.PathLike[str] | None = None,
        max_workers: int = 8,
    ) -> None:
        if socket_path is None:
            self._dir = tempfile.mkdtemp(prefix='postern-')
            self._path = os.path.join(self._dir, 'hatch.sock')
        else:
            self._dir = None
            self._path = os.fspath(socket_path)
        # Guards the stage and the server.
        self._lock = threading.Lock()
        self._stage = _lifecycle.Stage.IDLE
        # None once closed: a stopped server keeps its completion queue's descriptors
        # until it is collected.
        self._server: grpc.Server | None = grpc.server(
            futures.ThreadPoolExecutor(max_workers=max_workers),
            interceptors=[_Allowlist(allowlist)],
        )
        # Set once the call that closed the hatch has torn it down.
        self._released = threading.Event()

    @property
    def socket_path(self) -> str:
        return self._path

    def _open_server(self) -> grpc.Server:
        """The server of a hatch that is not closed. Called with the lock held."""
        if self._server is None:
            raise _lifecycle.closed(self)
        return self._server

    def add_servicer(self, register: Callable[[typing.Any, grpc.Server], None], servicer: object) -> None:
        """Register a servicer via its generated ``add_<Service>Servicer_to_server``.

        Raises:
            RuntimeError: If the hatch is closed.
        """
        with self._lock:
            server = self._open_server()
        register(servicer, server)

    def start(self) -> None:
        """Start serving. Idempotent while open.

        A gRPC server cannot be restarted, so the hatch serves from here until
        :meth:`close`, reused across many calls.

        Raises:
            RuntimeError: If the hatch is closed, or gRPC cannot bind the socket. A
                hatch whose socket could not be bound stays idle.
        """
        with self._lock:
            server = self._open_server()
            if self._stage is _lifecycle.Stage.SERVING:
                return
            # Bound here and not at construction: gRPC releases a bound port only by
            # stopping a server that was started.
            server.add_insecure_port(f'unix:{self._path}')
            try:
                server.start()
            except BaseException:
                # The port cannot be bound a second time, so no later start can
                # serve: the hatch is closed. A server that gRPC did not start
                # keeps its listener even so.
                self._stage = _lifecycle.Stage.CLOSED
                self._server = None
                self._release(server, bound=True)
                raise
            self._stage = _lifecycle.Stage.SERVING
            # The non-root guest must be able to connect, and umask would otherwise
            # decide whether it can. Host-side isolation rests on the 0700 mkdtemp
            # dir when the hatch owns its path, or on the caller's own directory
            # when ``socket_path`` was supplied — never on the socket mode.
            with contextlib.suppress(OSError):
                os.chmod(self._path, 0o666)  # noqa: S103 — see above
        log.info('grpc hatch serving at %s', self._path)

    @contextlib.contextmanager
    def accepting(self) -> Generator[GrpcHatch, None, None]:
        """Ensure the hatch is serving for the block.

        It stays up afterwards so a later call can reuse it, and is stopped only
        by :meth:`close`.
        """
        self.start()
        yield self

    def close(self) -> None:
        """Stop serving and remove the socket. Terminal and idempotent.

        Returns once the server has stopped, also when another thread's ``close``
        is the one that stops it. Every call in flight is cancelled, and nothing
        listens on the socket any more, including for a guest that still has it
        bound. A handler thread that is still running is not waited for. A server
        that has not stopped after ``_STOP_TIMEOUT`` seconds is logged at
        ``WARNING`` and left.
        """
        with self._lock:
            server, self._server = self._server, None
            serving = self._stage is _lifecycle.Stage.SERVING
            self._stage = _lifecycle.Stage.CLOSED
        if server is None:
            self._released.wait()
            return
        self._release(server, bound=serving)

    def _release(self, server: grpc.Server, *, bound: bool) -> None:
        """Tear the hatch down, in the one call that moved it to closed."""
        try:
            if bound:
                if not server.stop(0).wait(_STOP_TIMEOUT):
                    log.warning('grpc hatch at %s had not stopped %g s after its close', self._path, _STOP_TIMEOUT)
                with contextlib.suppress(OSError):
                    os.unlink(self._path)
                log.info('grpc hatch at %s stopped', self._path)
            if self._dir is not None:
                with contextlib.suppress(OSError):
                    os.rmdir(self._dir)
        finally:
            self._released.set()
