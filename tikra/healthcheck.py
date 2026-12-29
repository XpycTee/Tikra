from http.client import HTTPConnection, HTTPException

from tikra.core.config import http_listener_from_environment


def main() -> int:
    hosts, port = http_listener_from_environment()
    loopbacks = {"0.0.0.0": "127.0.0.1", "::": "::1"}
    for host in hosts:
        connection = HTTPConnection(loopbacks.get(host, host), port, timeout=2)
        try:
            connection.request("GET", "/livez")
            if connection.getresponse().status == 200:
                return 0
        except (OSError, HTTPException):
            continue
        finally:
            connection.close()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
