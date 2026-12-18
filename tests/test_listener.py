import errno
import socket

import pytest

from tikra.core.listener import create_listen_sockets, format_listen_address


def test_format_listen_address() -> None:
    assert format_listen_address("0.0.0.0", 8000) == "0.0.0.0:8000"
    assert format_listen_address("::", 8000) == "[::]:8000"
    assert format_listen_address("fd00:16:43::2", 8443) == "[fd00:16:43::2]:8443"


def test_create_listen_sockets_binds_ipv4() -> None:
    sockets = create_listen_sockets(("127.0.0.1",), 0)
    try:
        assert len(sockets) == 1
        sock = sockets[0]
        assert sock.family == socket.AF_INET
        assert sock.getsockname()[0] == "127.0.0.1"
    finally:
        for sock in sockets:
            sock.close()


def test_create_listen_sockets_binds_ipv6_without_dual_stack() -> None:
    try:
        sockets = create_listen_sockets(("::1",), 0)
    except OSError as exc:
        pytest.skip(f"IPv6 loopback is unavailable: {exc}")

    try:
        assert len(sockets) == 1
        sock = sockets[0]
        assert sock.family == socket.AF_INET6
        assert sock.getsockname()[0] == "::1"
        assert sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 1
    finally:
        for sock in sockets:
            sock.close()


def test_create_listen_sockets_binds_ipv4_and_ipv6_on_same_port() -> None:
    probe = create_listen_sockets(("127.0.0.1",), 0)
    try:
        port = probe[0].getsockname()[1]
    finally:
        probe[0].close()

    try:
        sockets = create_listen_sockets(("127.0.0.1", "::1"), port)
    except OSError as exc:
        pytest.skip(f"IPv4/IPv6 dual binding is unavailable: {exc}")

    try:
        assert len(sockets) == 2
        assert {sock.family for sock in sockets} == {
            socket.AF_INET,
            socket.AF_INET6,
        }
        assert {sock.getsockname()[1] for sock in sockets} == {port}
    finally:
        for sock in sockets:
            sock.close()


def test_create_listen_sockets_closes_bound_sockets_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_socket = socket.socket
    created: list[TrackingSocket] = []

    class TrackingSocket:
        def __init__(self, wrapped: socket.socket) -> None:
            self.wrapped = wrapped
            self.closed = False

        def setsockopt(self, *args: object) -> None:
            self.wrapped.setsockopt(*args)

        def bind(self, address: tuple[str, int]) -> None:
            if address[0] == "192.0.2.1":
                raise OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")
            self.wrapped.bind(address)

        def close(self) -> None:
            self.closed = True
            self.wrapped.close()

    def tracking_socket(*args: object, **kwargs: object) -> TrackingSocket:
        sock = TrackingSocket(real_socket(*args, **kwargs))
        created.append(sock)
        return sock

    monkeypatch.setattr(
        "tikra.core.listener.socket.socket",
        tracking_socket,
    )

    with pytest.raises(OSError, match="Cannot bind to 192.0.2.1"):
        create_listen_sockets(("127.0.0.1", "192.0.2.1"), 0)

    assert len(created) == 2
    assert all(sock.closed for sock in created)


def test_create_listen_sockets_requires_an_address() -> None:
    with pytest.raises(ValueError, match="At least one listen address"):
        create_listen_sockets((), 8000)
