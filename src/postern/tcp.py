"""TCP socket hatches: a TCP port on the guest's loopback, served by a handler on the host.

A `TcpSocketHatch` names a port in the guest and the handler that serves it. For
tools that speak TCP and cannot dial a Unix socket.

    from postern import Sandbox
    from postern.tcp import TcpSocketHatch

    sandbox = Sandbox(profile, forwards=[TcpSocketHatch(8080, '/run/files/control.sock')])
    sandbox.run(['curl', 'http://127.0.0.1:8080/x'])

What a handler receives for each launch, how it serves it, and what it may trust
are in `postern.handlers`.
"""

from __future__ import annotations

import dataclasses
import os


@dataclasses.dataclass(frozen=True)
class TcpSocketHatch:
    """Serve ``guest_port`` on the guest's loopback with the handler listening at ``handler``.

    Attributes:
        guest_port: The TCP port, 1 to 65535. Postern opens it from the host, so a
            port below 1024 needs no capability in the guest.
        handler: The handler's control socket, a Unix socket a
            `postern.handlers.Receiver` listens on.
    """

    guest_port: int
    handler: str | os.PathLike[str]

    def __post_init__(self) -> None:
        if isinstance(self.guest_port, bool) or not isinstance(self.guest_port, int):
            raise TypeError(f'TcpSocketHatch.guest_port must be an int, got {self.guest_port!r}')
        if not 1 <= self.guest_port <= 65535:
            raise ValueError(f'TcpSocketHatch.guest_port must be 1 to 65535, got {self.guest_port}')
