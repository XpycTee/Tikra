from collections.abc import Iterable
import ipaddress
import socket


def format_listen_address(host: str, port: int) -> str:
    address = ipaddress.ip_address(host)
    if address.version == 6:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def create_listen_sockets(
    hosts: Iterable[str],
    port: int,
) -> list[socket.socket]:
    addresses = [ipaddress.ip_address(host) for host in hosts]
    if not addresses:
        raise ValueError("At least one listen address is required.")

    sockets: list[socket.socket] = []
    for address in addresses:
        host = str(address)
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Explicit IPv4 and IPv6 listeners must not overlap on the same port.
            if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((host, port))
        except OSError as exc:
            sock.close()
            for bound_socket in sockets:
                bound_socket.close()
            address_text = format_listen_address(host, port)
            message = exc.strerror or str(exc)
            raise OSError(
                exc.errno,
                f"Cannot bind to {address_text}: {message}",
            ) from exc
        sockets.append(sock)
    return sockets
