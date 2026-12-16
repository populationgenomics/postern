"""The gRPC escape hatch: the sandbox's typed doorway to the outside.

A `GrpcHatch` serves host-provided `grpc` servicers over a Unix domain socket
bound into the sandbox, gated by a method allowlist — only the exact
``/package.Service/Method`` names you list are reachable; anything else is
`PERMISSION_DENIED`. The servicer runs in the controller; the guest
calls it with the generated stub over ``unix:$POSTERN_HATCH``.

The hatch is configuration. Every launch is served by a `grpc.Server` of its
own, on a socket of its own, from before the guest's command starts until the
launch's `postern.Process` is closed: there is nothing to start or close, and
two launches share no server, listener or thread pool.

Requires the ``grpc`` extra (``pip install 'postern[grpc]'``). ``import
postern.grpc`` only where you use it; the bare `Sandbox` stays dependency-free.

    from postern import Sandbox, SandboxProfile
    from postern.grpc import GrpcHatch
    import greeter_pb2_grpc

    hatch = GrpcHatch(allowlist={'/greeter.Greeter/SayHello'})
    hatch.add_servicer(greeter_pb2_grpc.add_GreeterServicer_to_server, MyGreeter())
    sandbox = Sandbox(SandboxProfile.with_venv('/opt/env'), hatch=hatch)
    sandbox.run_python(guest_code)   # guest dials unix:$POSTERN_HATCH with the stub

A servicer that must know which launch calls it is made per launch, from the
token the caller gave that launch:

    hatch.add_servicer_factory(
        greeter_pb2_grpc.add_GreeterServicer_to_server,
        lambda launch_token: MyGreeter(session=sessions[launch_token]),
    )
    sandbox.run_python(guest_code, launch_token=b'session-4')
"""

from __future__ import annotations

import contextlib
import logging
import os
import threading
import time
import typing
from collections.abc import Callable, Generator
from concurrent import futures

import grpc

from postern import _log

log = logging.getLogger(__name__)

_Servicer = typing.TypeVar('_Servicer')

# How long ending a launch waits for its server to stop and its servicer methods to return.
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
    """Serve allowlisted `grpc` servicers to each launch over a Unix socket of its own.

    Configuration only: it holds what to serve and serves nothing itself, so one
    `GrpcHatch` may be given to any number of sandboxes and launches, concurrent
    ones included. Each launch gets its own `grpc.Server`, listener and thread
    pool, started before the guest's command runs and stopped when the launch's
    `postern.Process` is closed. Nothing of the server is shared between two
    launches. Register every servicer before the first launch.

    Closing a launch aborts the guest's calls and then waits up to 5 seconds for
    the servicer methods still running to return, so that a closed launch has
    nothing of its own left running. One that outlives the wait is logged at
    WARNING and left to return on its thread.

    Threads. A servicer's methods run on its launch's pool, up to ``max_workers``
    at once. A servicer registered with :meth:`add_servicer` is the one object
    for every launch, so concurrent launches call it from their own pools at the
    same time. A factory given to :meth:`add_servicer_factory` is called on the
    thread that starts the launch. None of these threads may ``os.fork()``.

    Args:
        allowlist: The full method names, ``/package.Service/Method``, the guest
            may call. Any other is ``PERMISSION_DENIED``.
        max_workers: The size of each launch's thread pool, at least 1.

    Raises:
        TypeError: If ``max_workers`` is not an int.
        ValueError: If ``max_workers`` is less than 1.
    """

    def __init__(self, allowlist: typing.Iterable[str], *, max_workers: int = 8) -> None:
        if not isinstance(max_workers, int) or isinstance(max_workers, bool):
            raise TypeError(f'GrpcHatch.max_workers must be an int, got {max_workers!r}')
        if max_workers < 1:
            raise ValueError(f'GrpcHatch.max_workers must be at least 1, got {max_workers}')
        self._allowlist = frozenset(allowlist)
        self._max_workers = max_workers
        self._registrations: list[Callable[[bytes, grpc.Server], None]] = []

    def add_servicer(self, register: Callable[[_Servicer, grpc.Server], None], servicer: _Servicer) -> None:
        """Serve ``servicer`` to every launch, via its generated ``add_<Service>Servicer_to_server``."""
        self._registrations.append(lambda _launch_token, server: register(servicer, server))

    def add_servicer_factory(
        self, register: Callable[[_Servicer, grpc.Server], None], factory: Callable[[bytes], _Servicer]
    ) -> None:
        """Serve each launch a servicer of its own.

        Args:
            register: The generated ``add_<Service>Servicer_to_server``.
            factory: Called once per launch with the launch's token
                (``launch_token`` on `postern.Sandbox.run` and the other launch
                methods; ``b''`` if it gave none) to make that launch's servicer.
                It runs before the guest's command starts, and an exception from
                it fails the launch unchanged. `postern.Sandbox.verify` launches
                too, with an empty token.
        """
        self._registrations.append(lambda launch_token, server: register(factory(launch_token), server))

    @contextlib.contextmanager
    def serving(self, socket_path: str, launch_token: bytes) -> Generator[None, None, None]:
        """Serve one launch at ``socket_path`` for the block. Called by `postern.Sandbox`.

        The block is entered with the socket bound and the server started, and left
        with the listener down and the socket file removed. A call still in a
        servicer method then is aborted for the guest, and the method is waited
        for. The whole of that is bounded at 5 seconds: a server that has not
        stopped by then, or a method that has not returned, is logged at WARNING
        and left behind. A servicer method that ends its own launch is not waited
        for by itself.

        Args:
            socket_path: Where to bind, in a directory only the caller can reach:
                the caller sets the socket's mode and owner once this has bound it.
            launch_token: What each servicer factory is called with.
        """
        # Each worker adds itself as it starts: the pool has no public list of its threads.
        workers: list[threading.Thread] = []
        pool = futures.ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix='postern-grpc',
            initializer=lambda: workers.append(threading.current_thread()),
        )
        server = grpc.server(pool, interceptors=[_Allowlist(self._allowlist)])
        started = False
        try:
            for registration in tuple(self._registrations):
                registration(launch_token, server)
            server.add_insecure_port(f'unix:{socket_path}')
            server.start()
            started = True
            log.info('grpc hatch serving at %s', socket_path)
            yield
        finally:
            deadline = time.monotonic() + _STOP_TIMEOUT
            try:
                # Waited for, so the listener is down when this returns; stop() on a server never started is a no-op.
                stopped = server.stop(0).wait(_STOP_TIMEOUT)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(socket_path)
            finally:
                # grpc never shuts down the pool it is given. An idle worker ends at once.
                pool.shutdown(wait=False, cancel_futures=True)
            running = _outliving(workers, deadline)
            if not stopped:
                log.warning('grpc hatch at %s had not stopped after %g s', socket_path, _STOP_TIMEOUT)
            elif running:
                log.warning(
                    'grpc hatch at %s stopped with %d servicer method(s) still running after %g s',
                    socket_path,
                    running,
                    _STOP_TIMEOUT,
                )
            elif started:
                log.info('grpc hatch at %s stopped', socket_path)


def _outliving(workers: list[threading.Thread], deadline: float) -> int:
    """Wait until ``deadline`` for ``workers`` to end, and count those that have not.

    The calling thread is left out: a servicer method that closes its own launch cannot wait for itself.
    """
    others = [worker for worker in tuple(workers) if worker is not threading.current_thread()]
    for worker in others:
        worker.join(max(0.0, deadline - time.monotonic()))
    return sum(worker.is_alive() for worker in others)
