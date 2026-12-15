"""TCP socket hatches: a TCP port on the guest's loopback, served by a handler on the host.

A `TcpSocketHatch` names a port in the guest and the handler that serves it. For
tools that speak TCP and cannot dial a Unix socket.

    from postern import Sandbox
    from postern.handlers import to_service
    from postern.tcp import TcpSocketHatch

    sandbox = Sandbox(profile, forwards=[TcpSocketHatch(8080, to_service('/run/files/control.sock'))])
    sandbox.run(['curl', 'http://127.0.0.1:8080/x'])

What a handler receives for each launch, the handlers postern ships, and what one
may trust are in `postern.handlers`.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable

from postern import handlers


@dataclasses.dataclass(frozen=True)
class TcpSocketHatch:
    """Serve ``guest_port`` on the guest's loopback with ``handler``.

    Configuration only: each launch opens the port afresh and calls ``handler``
    with that launch's listener.

    Attributes:
        guest_port: The TCP port, 1 to 65535. Postern opens it from the host, so a
            port below 1024 needs no capability in the guest.
        handler: Called once per launch with its `postern.handlers.Handoff`, as
            `postern.handlers` describes. `postern.handlers.to_service` makes one
            from a service's control socket.

    Raises:
        TypeError: If ``guest_port`` is not an int, or ``handler`` is not callable.
        ValueError: If ``guest_port`` is not 1 to 65535.
    """

    guest_port: int
    handler: Callable[[handlers.Handoff], None]

    def __post_init__(self) -> None:
        if isinstance(self.guest_port, bool) or not isinstance(self.guest_port, int):
            raise TypeError(f'TcpSocketHatch.guest_port must be an int, got {self.guest_port!r}')
        if not 1 <= self.guest_port <= 65535:
            raise ValueError(f'TcpSocketHatch.guest_port must be 1 to 65535, got {self.guest_port}')
        handlers.check_handler('TcpSocketHatch', self.handler)
