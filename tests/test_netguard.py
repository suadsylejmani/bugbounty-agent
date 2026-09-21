"""Runtime socket guard."""

from __future__ import annotations

import socket
from collections.abc import Iterator

import pytest

from bugbounty_agent.core.errors import NetworkAccessDeniedError
from bugbounty_agent.core.netguard import (
    install_network_guard,
    network_is_sanctioned,
    sanctioned_network,
    uninstall_network_guard,
)


@pytest.fixture
def guard() -> Iterator[None]:
    install_network_guard()
    try:
        yield
    finally:
        uninstall_network_guard()


def test_direct_socket_use_is_denied(guard: None) -> None:
    """What an agent reaching for socket.socket() directly would hit."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        with pytest.raises(NetworkAccessDeniedError, match="ControlledHTTPClient"):
            sock.connect(("192.0.2.1", 80))
        with pytest.raises(NetworkAccessDeniedError):
            sock.connect_ex(("192.0.2.1", 80))

    with pytest.raises(NetworkAccessDeniedError):
        socket.create_connection(("192.0.2.1", 80), timeout=0.01)


def test_sanctioned_context_permits_connections(guard: None) -> None:
    """Inside sanctioned_network the real socket call goes through."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    address = listener.getsockname()
    try:
        assert network_is_sanctioned() is False
        with sanctioned_network():
            assert network_is_sanctioned() is True
            with socket.create_connection(address, timeout=1.0) as connected:
                assert connected.getpeername() == address
        assert network_is_sanctioned() is False
    finally:
        listener.close()


def test_permission_does_not_leak_out_of_the_context(guard: None) -> None:
    with sanctioned_network():
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        with pytest.raises(NetworkAccessDeniedError):
            sock.connect(("192.0.2.1", 80))


def test_install_and_uninstall_are_idempotent() -> None:
    original = socket.socket.connect
    install_network_guard()
    install_network_guard()
    assert socket.socket.connect is not original
    uninstall_network_guard()
    uninstall_network_guard()
    assert socket.socket.connect is original
