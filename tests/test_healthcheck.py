from http.client import HTTPException
from unittest.mock import Mock, call

import pytest

from tikra import healthcheck


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0.0.0.0", "127.0.0.1"),
        ("[::]", "::1"),
        ("[fd00::2]", "fd00::2"),
        ("192.0.2.1", "192.0.2.1"),
    ],
)
def test_http_probe(monkeypatch: pytest.MonkeyPatch, raw: str, expected: str) -> None:
    monkeypatch.setenv("TIKRA_LISTEN_HOST", raw)
    monkeypatch.setenv("TIKRA_LISTEN_PORT", "9123")
    factory = Mock()
    monkeypatch.setattr(healthcheck, "HTTPConnection", factory)
    connection = factory.return_value
    connection.getresponse.return_value.status = 200
    assert healthcheck.main() == 0
    factory.assert_called_once_with(expected, 9123, timeout=2)
    connection.request.assert_called_once_with("GET", "/livez")
    connection.close.assert_called_once()


@pytest.mark.parametrize(("status", "exit_code"), [(200, 0), (302, 1), (503, 1)])
def test_probe_fallback(
    monkeypatch: pytest.MonkeyPatch, status: int, exit_code: int
) -> None:
    monkeypatch.setenv("TIKRA_LISTEN_HOST", "0.0.0.0,::,192.0.2.1")
    monkeypatch.setenv("TIKRA_LISTEN_PORT", "8000")
    factory = Mock()
    monkeypatch.setattr(healthcheck, "HTTPConnection", factory)
    factory.return_value.getresponse.side_effect = [
        OSError(), HTTPException(), Mock(status=status)
    ]
    assert healthcheck.main() == exit_code
    assert factory.call_args_list == [
        call(host, 8000, timeout=2) for host in ("127.0.0.1", "::1", "192.0.2.1")
    ]
    assert factory.return_value.close.call_count == 3
