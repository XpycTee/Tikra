import logging
import re
from urllib.parse import urlparse

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
import pytest

from tikra.core.config import Settings
from tikra.core.exceptions import AcmeError
from tikra.core.logging import (
    KeyValueFormatter,
    configure_logging,
    log_event,
    parse_log_levels,
    request_logging_middleware,
)
from tikra.services import checker


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def captured_records() -> list[logging.LogRecord]:
    configure_logging("DEBUG")
    logger = logging.getLogger("tikra")
    handler = _ListHandler()
    logger.addHandler(handler)
    try:
        yield handler.records
    finally:
        logger.removeHandler(handler)
        configure_logging("INFO")


def _formatted(records: list[logging.LogRecord]) -> list[str]:
    formatter = KeyValueFormatter()
    return [formatter.format(record) for record in records]


def test_parse_log_levels_accepts_component_overrides() -> None:
    assert parse_log_levels("tikra.auth=DEBUG, tikra.validation=info") == (
        ("tikra.auth", "DEBUG"),
        ("tikra.validation", "INFO"),
    )
    assert parse_log_levels("") == ()


@pytest.mark.parametrize(
    "value",
    [
        "tikra.auth=TRACE",
        "root=DEBUG",
        "tikra.auth",
        "tikra.auth=DEBUG,tikra.auth=INFO",
    ],
)
def test_parse_log_levels_rejects_invalid_configuration(value: str) -> None:
    with pytest.raises(ValueError):
        parse_log_levels(value)


def test_settings_normalize_and_validate_logging_configuration() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        debug=True,
        log_level="debug",
        log_levels=(("tikra.auth", "info"),),
    )

    assert settings.log_level == "DEBUG"
    assert settings.log_levels == (("tikra.auth", "INFO"),)

    with pytest.raises(ValueError, match="Invalid log level"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            debug=True,
            log_level="verbose",
        )

    with pytest.raises(ValueError, match="Invalid logger name"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            debug=True,
            log_levels="root=DEBUG",
        )


def test_configure_logging_applies_component_levels_without_duplicate_handlers() -> None:
    logger = logging.getLogger("tikra")
    configure_logging("INFO", (("tikra.auth", "DEBUG"),))
    configure_logging("INFO", (("tikra.auth", "DEBUG"),))

    try:
        assert logging.getLogger("tikra").getEffectiveLevel() == logging.INFO
        assert logging.getLogger("tikra.auth").getEffectiveLevel() == logging.DEBUG
        assert logging.getLogger("tikra.validation").getEffectiveLevel() == logging.INFO
        assert logging.getLogger("tikra").propagate is False
        tikra_handlers = [
            handler
            for handler in logger.handlers
            if getattr(handler, "_tikra_handler", False)
        ]
        assert len(tikra_handlers) == 1
    finally:
        configure_logging("INFO")


def test_log_event_redacts_sensitive_fields_and_escapes_values(
    captured_records: list[logging.LogRecord],
) -> None:
    log_event(
        logging.getLogger("tikra.test"),
        logging.INFO,
        "test.event",
        token="secret-token-value",
        signature="secret-signature-value",
        note="line one\nline two",
        count=2,
        enabled=True,
        empty="",
        missing=None,
    )

    assert len(captured_records) == 1
    line = _formatted(captured_records)[0]
    assert "event=test.event" in line
    assert "token=[redacted]" in line
    assert "signature=[redacted]" in line
    assert "secret-token-value" not in line
    assert "secret-signature-value" not in line
    assert 'note="line one\\nline two"' in line
    assert "count=2" in line
    assert "enabled=true" in line
    assert 'empty=""' in line
    assert "missing=-" in line
    assert "request_id=-" in line


@pytest.mark.asyncio
async def test_request_middleware_correlates_logs_and_returns_generated_request_id(
    captured_records: list[logging.LogRecord],
) -> None:
    app = FastAPI()

    @app.middleware("http")
    async def log_requests(request, call_next):
        return await request_logging_middleware(request, call_next)

    @app.get("/orders/{order_id}")
    async def get_order(order_id: int) -> dict[str, int]:
        log_event(
            logging.getLogger("tikra.test"),
            logging.INFO,
            "test.route",
            order_id=order_id,
        )
        return {"order_id": order_id}

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="https://ra.example.test",
    ) as client:
        response = await client.get(
            "/orders/42",
            headers={"X-Request-ID": "client-supplied-id"},
        )

    request_id = response.headers["X-Request-ID"]
    assert re.fullmatch(r"[0-9a-f]{32}", request_id)
    assert request_id != "client-supplied-id"

    lines = _formatted(captured_records)
    route_line = next(line for line in lines if "event=test.route " in line)
    access_line = next(line for line in lines if "event=http.request " in line)
    assert f"request_id={request_id}" in route_line
    assert f"request_id={request_id}" in access_line
    assert "path=/orders/{order_id}" in access_line
    assert "status=200" in access_line
    assert "client-supplied-id" not in "\n".join(lines)

    client_line = next(line for line in lines if "event=http.request.client " in line)
    assert f"request_id={request_id}" in client_line
    assert "client_ip=127.0.0.1" in client_line


@pytest.mark.asyncio
async def test_client_ip_is_logged_only_at_debug_level(
    captured_records: list[logging.LogRecord],
) -> None:
    configure_logging("INFO")
    captured_records.clear()
    app = FastAPI()

    @app.middleware("http")
    async def log_requests(request, call_next):
        return await request_logging_middleware(request, call_next)

    @app.get("/health")
    async def health() -> dict[str, bool]:
        return {"ok": True}

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="https://ra.example.test",
    ) as client:
        response = await client.get("/health")

    assert response.status_code == 200
    lines = _formatted(captured_records)
    assert any("event=http.request " in line for line in lines)
    assert not any("event=http.request.client " in line for line in lines)
    assert not any("client_ip=" in line for line in lines)


@pytest.mark.asyncio
async def test_http_validation_logs_stages_without_exposing_tokens(
    captured_records: list[logging.LogRecord],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "validation-token-that-must-stay-private"
    thumbprint = "validation-thumbprint-that-must-stay-private"

    class Response:
        status_code = 200
        text = f"{token}.{thumbprint}\n"

    class Client:
        def __init__(self, **kwargs: object) -> None:
            self.options = kwargs

        async def __aenter__(self) -> "Client":
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def get(self, url: str) -> Response:
            return Response()

    monkeypatch.setattr(checker.httpx2, "AsyncClient", Client)

    await checker.verify_http01("www.example.test", token, thumbprint)

    lines = _formatted(captured_records)
    joined = "\n".join(lines)
    assert "event=validation.http01.start " in joined
    assert "event=validation.http01.response " in joined
    assert "event=validation.http01.result " in joined
    assert "result=ok" in joined
    assert "status_code=200" in joined
    assert token not in joined
    assert thumbprint not in joined


@pytest.mark.asyncio
async def test_dns_validation_logs_failure_without_exposing_txt_values(
    captured_records: list[logging.LogRecord],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "dns-token-that-must-stay-private"
    thumbprint = "dns-thumbprint-that-must-stay-private"
    observed_txt = "wrong-txt-value-that-must-stay-private"

    class Resolver:
        nameservers: list[str]

        def __init__(self) -> None:
            self.nameservers = []

        async def resolve(self, name: str, record_type: str) -> list[object]:
            return [type("Txt", (), {"strings": (observed_txt.encode(),)})()]

    monkeypatch.setattr(checker.dns.asyncresolver, "Resolver", Resolver)

    with pytest.raises(AcmeError):
        await checker.verify_dns01("www.example.test", token, thumbprint)

    lines = _formatted(captured_records)
    joined = "\n".join(lines)
    assert "event=validation.dns01.start " in joined
    assert "record_name=_acme-challenge.www.example.test" in joined
    assert "event=validation.dns01.result " in joined
    assert "reason=txt_mismatch" in joined
    assert "answers=1" in joined
    assert token not in joined
    assert thumbprint not in joined
    assert observed_txt not in joined


@pytest.mark.asyncio
async def test_tls_alpn_validation_logs_failure_without_exposing_secrets(
    captured_records: list[logging.LogRecord],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "tls-token-that-must-stay-private"
    thumbprint = "tls-thumbprint-that-must-stay-private"

    async def failing_open_connection(
        *args: object,
        **kwargs: object,
    ) -> tuple[object, object]:
        raise OSError("connection refused")

    monkeypatch.setattr(checker.asyncio, "open_connection", failing_open_connection)

    with pytest.raises(AcmeError):
        await checker.verify_tls_alpn_01("www.example.test", token, thumbprint)

    lines = _formatted(captured_records)
    joined = "\n".join(lines)
    assert "event=validation.tlsalp01.start " in joined
    assert "event=validation.tlsalp01.result " in joined
    assert "reason=connection" in joined
    assert token not in joined
    assert thumbprint not in joined


@pytest.mark.asyncio
async def test_unhandled_request_error_is_logged_with_request_id(
    captured_records: list[logging.LogRecord],
) -> None:
    app = FastAPI()

    @app.middleware("http")
    async def log_requests(request, call_next):
        return await request_logging_middleware(request, call_next)

    @app.get("/fail")
    async def fail() -> dict[str, bool]:
        raise RuntimeError("unexpected failure")

    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="https://ra.example.test",
    ) as client:
        response = await client.get("/fail")

    assert response.status_code == 500
    error_line = next(
        line for line in _formatted(captured_records) if "event=http.request " in line
    )
    assert "status=500" in error_line
    assert "outcome=error" in error_line
    assert "RuntimeError: unexpected failure" in error_line
    assert re.search(r"request_id=[0-9a-f]{32}", error_line)
