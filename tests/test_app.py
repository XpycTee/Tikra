import importlib
import logging
from pathlib import Path
from urllib.parse import urlparse

import pytest
from fastapi import HTTPException, Request
from httpx import ASGITransport, AsyncClient

from tikra.core.config import Settings
from tikra.core.exceptions import AcmeError
from tikra.services.mikrotik import DummyCAProvider, RouterOSCAProvider


@pytest.mark.asyncio
async def test_application_lifespan_and_nonce_middleware(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test/acme"),
        data_dir=tmp_path,
        debug=True,
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.app

    assert isinstance(app.state.ca_provider, DummyCAProvider)

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://ra.example.test",
        ) as client:
            nonce_response = await client.get("/new-nonce")
            head_nonce_response = await client.head("/new-nonce")
            directory_response = await client.get("/directory")

        assert nonce_response.status_code == 204
        assert nonce_response.headers["Replay-Nonce"]
        assert nonce_response.headers["Cache-Control"] == "no-store"
        assert nonce_response.headers["X-Request-ID"]
        assert head_nonce_response.status_code == 200
        assert head_nonce_response.headers["Replay-Nonce"]
        assert head_nonce_response.headers["X-Request-ID"]
        assert directory_response.status_code == 200
        assert directory_response.json()["newNonce"] == (
            "https://ra.example.test/acme/new-nonce"
        )

    assert (tmp_path / "tikra.db").exists()


@pytest.mark.asyncio
async def test_livez_and_readyz_endpoints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        debug=True,
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.create_app()

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://ra.example.test",
        ) as client:
            livez_response = await client.get("/livez")
            readyz_response = await client.get("/readyz")

    assert livez_response.status_code == 200
    assert livez_response.headers["content-type"] == "application/json"
    assert livez_response.headers["cache-control"] == "no-store"
    assert livez_response.json() == {"status": "ok"}

    assert readyz_response.status_code == 200
    assert readyz_response.headers["content-type"] == "application/health+json"
    assert readyz_response.headers["cache-control"] == "no-store"
    assert readyz_response.json() == {
        "status": "pass",
        "checks": {"mikrotik": {"status": "pass"}},
    }


@pytest.mark.asyncio
async def test_readyz_returns_503_when_routeros_is_unreachable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        ca_provider="routeros",
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.create_app()

    async def unhealthy() -> tuple[bool, str | None]:
        return False, "connection refused"

    monkeypatch.setattr(app.state.ca_provider, "check_health", unhealthy)

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://ra.example.test",
        ) as client:
            response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.headers["content-type"] == "application/health+json"
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "status": "fail",
        "checks": {
            "mikrotik": {"status": "fail", "output": "connection refused"},
        },
    }


@pytest.mark.asyncio
async def test_application_uses_forwarded_client_ip_only_from_trusted_proxy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        debug=True,
        proxy_trusted_hosts=("192.0.2.10",),
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.create_app()

    async def client_ip(request: Request) -> dict[str, str]:
        return {"client_ip": request.client.host}

    app.add_api_route("/client-ip", client_ip, methods=["GET"])

    async with AsyncClient(
        transport=ASGITransport(app=app, client=("192.0.2.10", 1234)),
        base_url="http://ra.example.test",
    ) as client:
        trusted_response = await client.get(
            "/client-ip",
            headers={"X-Forwarded-For": "198.51.100.25"},
        )

    async with AsyncClient(
        transport=ASGITransport(app=app, client=("192.0.2.11", 1234)),
        base_url="http://ra.example.test",
    ) as client:
        untrusted_response = await client.get(
            "/client-ip",
            headers={"X-Forwarded-For": "198.51.100.25"},
        )

    assert trusted_response.json() == {"client_ip": "198.51.100.25"}
    assert untrusted_response.json() == {"client_ip": "192.0.2.11"}


def test_create_app_selects_routeros_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        ca_provider="routeros",
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")

    app = main_module.create_app()

    assert isinstance(app.state.ca_provider, RouterOSCAProvider)


@pytest.mark.asyncio
async def test_plain_http_base_url_warns_in_production_but_does_not_block_startup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(
        base_url=urlparse("http://ra.example.test"),
        data_dir=tmp_path,
        ca_provider="routeros",
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.create_app()

    async with app.router.lifespan_context(app):
        assert (
            "TIKRA_BASE_URL uses plain HTTP. RFC 8555 requires HTTPS in production "
            "(use a reverse proxy with TLS termination or enable "
            "TIKRA_HTTPS_ENABLED=true)."
            in caplog.text
        )


@pytest.mark.asyncio
async def test_plain_http_mikrotik_url_warns_but_does_not_block_startup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        ca_provider="routeros",
        mikrotik_url="http://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.create_app()

    async with app.router.lifespan_context(app):
        assert "TIKRA_MIKROTIK_URL uses plain HTTP. HTTPS is recommended" in caplog.text


@pytest.mark.asyncio
async def test_https_mikrotik_url_does_not_warn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        ca_provider="routeros",
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.create_app()

    async with app.router.lifespan_context(app):
        assert "TIKRA_MIKROTIK_URL uses plain HTTP" not in caplog.text


@pytest.mark.asyncio
async def test_plain_http_base_url_does_not_warn_in_debug_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(
        base_url=urlparse("http://ra.example.test"),
        data_dir=tmp_path,
        debug=True,
    )
    monkeypatch.setattr(
        Settings,
        "from_environment",
        classmethod(lambda cls: settings),
    )
    main_module = importlib.import_module("tikra.main")
    app = main_module.create_app()

    async with app.router.lifespan_context(app):
        assert "TIKRA_BASE_URL uses plain HTTP" not in caplog.text


@pytest.mark.parametrize("enabled", [False, True])
async def test_public_docs_and_response_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
        docs_enabled=enabled,
    )
    monkeypatch.setattr(Settings, "from_environment", classmethod(lambda cls: settings))
    app = importlib.import_module("tikra.main").create_app()
    assert "/directory" in app.openapi()["paths"]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for path in ("/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json", "/directory"):
            response = await client.get(path)
            assert response.status_code == (200 if enabled or path == "/directory" else 404)
            assert response.headers["X-Frame-Options"] == "DENY"
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            assert response.headers["Referrer-Policy"] == "no-referrer"
            csp = response.headers["Content-Security-Policy"]
            assert "frame-ancestors 'none'" in csp
            assert "default-src 'none'" in csp
            if enabled and path in ("/docs", "/redoc", "/docs/oauth2-redirect"):
                assert "script-src 'unsafe-inline' https://cdn.jsdelivr.net" in csp
                assert "connect-src 'self'" in csp
                if path != "/docs/oauth2-redirect":
                    assert "/openapi.json" in response.text
            else:
                assert "unsafe-inline" not in csp


async def test_error_responses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"), data_dir=tmp_path, debug=True
    )
    monkeypatch.setattr(Settings, "from_environment", classmethod(lambda cls: settings))
    app = importlib.import_module("tikra.main").create_app()
    monkeypatch.setattr(logging.getLogger("tikra"), "handlers", [caplog.handler])

    @app.get("/failure/{kind}")
    async def failure(kind: str) -> None:
        if kind == "acme":
            raise AcmeError("serverInternal", "sensitive detail")
        if kind == "http":
            raise HTTPException(500, "sensitive detail")
        raise RuntimeError("sensitive detail")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for method, path, status in (
            ("GET", "/missing", 404),
            ("POST", "/directory", 405),
            ("GET", "/failure/acme", 500),
            ("GET", "/failure/http", 500),
            ("GET", "/failure/unexpected", 500),
        ):
            response = await client.request(method, path)
            assert response.status_code == status
            assert response.headers["Content-Type"] == "application/problem+json"
            assert response.headers["Cache-Control"] == "no-store"
            assert response.headers["X-Request-ID"]
            assert app.state.nonce_manager.consume(response.headers["Replay-Nonce"])
            assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
            if status == 405:
                allowed = {item.strip() for item in response.headers["Allow"].split(",")}
                head = await client.head(path)
                assert head.status_code in {200, 405}
                expected = {"GET", "HEAD"} if head.status_code == 200 else {"GET"}
                assert allowed == expected
            if status == 500:
                assert response.json() == {
                    "type": "urn:ietf:params:acme:error:serverInternal",
                    "detail": "Internal server error",
                }
            else:
                assert response.json()["type"] == "urn:ietf:params:acme:error:malformed"
    assert "sensitive detail" not in caplog.text
    assert "exception_class=RuntimeError" in caplog.text
