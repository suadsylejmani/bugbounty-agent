"""Process-wide socket guard.

"No agent may make network requests directly" is a rule that is worth more
than a comment. Installing the guard patches ``socket.socket.connect`` and
friends so any outbound connection raises
:class:`~bugbounty_agent.core.errors.NetworkAccessDeniedError` unless it
originates inside :func:`sanctioned_network` -- which only the controlled HTTP
client enters, and only after scope, policy and rate-limit checks have passed.

The permission is carried by a :class:`~contextvars.ContextVar`, so it is
scoped to the task that requested it and is not visible to other tasks.
"""

from __future__ import annotations

import contextvars
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .errors import NetworkAccessDeniedError

_SANCTIONED: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "bugbounty_agent_network_sanctioned", default=False
)

_ORIGINALS: dict[str, Any] = {}


def network_is_sanctioned() -> bool:
    """True when the current context is inside :func:`sanctioned_network`."""
    return _SANCTIONED.get()


@contextmanager
def sanctioned_network() -> Iterator[None]:
    """Permit outbound sockets for the duration of the block.

    Used exclusively by the controlled HTTP client, after every gate passed.
    """
    token = _SANCTIONED.set(True)
    try:
        yield
    finally:
        _SANCTIONED.reset(token)


def _deny(destination: object) -> NetworkAccessDeniedError:
    return NetworkAccessDeniedError(
        "direct network access is denied: route every request through "
        f"ControlledHTTPClient (attempted connection to {destination!r})"
    )


def install_network_guard() -> None:
    """Patch the socket layer. Idempotent."""
    if _ORIGINALS:
        return

    _ORIGINALS["connect"] = socket.socket.connect
    _ORIGINALS["connect_ex"] = socket.socket.connect_ex
    _ORIGINALS["create_connection"] = socket.create_connection

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if not _SANCTIONED.get():
            raise _deny(address)
        return _ORIGINALS["connect"](self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> Any:
        if not _SANCTIONED.get():
            raise _deny(address)
        return _ORIGINALS["connect_ex"](self, address)

    def guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if not _SANCTIONED.get():
            raise _deny(address)
        return _ORIGINALS["create_connection"](address, *args, **kwargs)

    socket.socket.connect = guarded_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = guarded_connect_ex  # type: ignore[method-assign]
    socket.create_connection = guarded_create_connection  # type: ignore[assignment]


def uninstall_network_guard() -> None:
    """Restore the original socket functions. Idempotent."""
    if not _ORIGINALS:
        return
    socket.socket.connect = _ORIGINALS.pop("connect")  # type: ignore[method-assign]
    socket.socket.connect_ex = _ORIGINALS.pop("connect_ex")  # type: ignore[method-assign]
    socket.create_connection = _ORIGINALS.pop("create_connection")  # type: ignore[assignment]
    _ORIGINALS.clear()


def guard_is_installed() -> bool:
    return bool(_ORIGINALS)
