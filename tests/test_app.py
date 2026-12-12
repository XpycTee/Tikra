import importlib
from pathlib import Path
from urllib.parse import urlparse

import pytest
from httpx import ASGITransport, AsyncClient

from tikra.core.config import Settings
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
            nonce_response = await client.get("/nonce")
            head_nonce_response = await client.head("/nonce")
            directory_response = await client.get("/directory")

        assert nonce_response.status_code == 204
        assert nonce_response.headers["Replay-Nonce"]
        assert nonce_response.headers["Cache-Control"] == "no-store"
        assert head_nonce_response.status_code == 200
        assert head_nonce_response.headers["Replay-Nonce"]
        assert directory_response.status_code == 200
        assert directory_response.json()["newNonce"] == (
            "https://ra.example.test/acme/nonce"
        )

    assert (tmp_path / "tikra.db").exists()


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
