import json
from pathlib import Path
from urllib.parse import urlparse

import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from joserfc import jws
from joserfc.jwk import generate_key
from sqlalchemy.ext.asyncio import async_sessionmaker

from tikra.api.dependencies import verify_account_jws, verify_revocation_jws
from tikra.core.config import Settings
from tikra.core.exceptions import AcmeError, register_exception_handlers
from tikra.core.rate_limit import consume_rate_limit, enforce_rate_limit
from tikra.core.security import ACME_JWS_REGISTRY, NonceManager
from tikra.db.models import Account
from tikra.db.session import create_db_engine, init_db


@pytest_asyncio.fixture
async def rate_limit_session_factory(tmp_path: Path):
    engine = create_db_engine(tmp_path / "tikra.db")
    await init_db(engine)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


@pytest.mark.asyncio
async def test_fixed_window_limit_and_retry_after(rate_limit_session_factory) -> None:
    async with rate_limit_session_factory() as session:
        assert await consume_rate_limit(session, "ip:test", 2, 60, now=121) is None
        assert await consume_rate_limit(session, "ip:test", 2, 60, now=122) is None
        assert await consume_rate_limit(session, "ip:test", 2, 60, now=123) == 57
        assert await consume_rate_limit(session, "ip:test", 2, 60, now=180) is None


@pytest.mark.asyncio
async def test_enforced_limit_returns_acme_429_and_retry_after(
    rate_limit_session_factory,
) -> None:
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/limited")
    async def limited() -> None:
        async with rate_limit_session_factory() as session:
            await enforce_rate_limit(session, "test", 1, 60)
            await enforce_rate_limit(session, "test", 1, 60)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/limited")

    assert response.status_code == 429
    assert response.headers["retry-after"].isdigit()
    assert response.json()["type"] == "urn:ietf:params:acme:error:rateLimited"


def test_rate_limit_settings_must_be_positive() -> None:
    with pytest.raises(ValueError, match="TIKRA_RATE_LIMIT_IP_GLOBAL"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            rate_limit_ip_global=0,
            debug=True,
        )


@pytest.mark.parametrize("path", ["/new-order", "/challenge/1", "/revoke-cert"])
async def test_ip_charged_once_and_account_only_after_signature_verification(
    rate_limit_session_factory, path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tikra.core.rate_limit.time.time", lambda: 121)
    app = FastAPI()
    register_exception_handlers(app)
    app.state.settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        debug=True,
        rate_limit_ip_sensitive=2,
        rate_limit_ip_mutating=2,
        rate_limit_account_global=1,
        rate_limit_account_mutating=1,
        rate_limit_account_sensitive=1,
    )
    app.state.session_factory = rate_limit_session_factory
    app.state.nonce_manager = NonceManager()
    verify = verify_revocation_jws if path == "/revoke-cert" else verify_account_jws

    @app.post(path, dependencies=[Depends(verify)])
    async def authenticated() -> None:
        pass

    key = generate_key("EC", "P-256", private=True)
    account = Account(
        jwk_thumbprint=key.thumbprint(), jwk_json=json.dumps(key.as_dict(private=False))
    )
    async with rate_limit_session_factory() as session:
        session.add(account)
        await session.commit()
    wrong_key = generate_key("EC", "P-256", private=True)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://ra.example.test",
        headers={"Content-Type": "application/jose+json"},
    ) as client:
        for signer, status in [(wrong_key, 400), (key, 200), (key, 429)]:
            protected = {
                "alg": "ES256",
                "nonce": app.state.nonce_manager.generate(),
                "url": app.state.settings.build_url(path),
                "kid": app.state.settings.build_url(f"/account/{account.public_id}"),
            }
            envelope = jws.serialize_json(
                {"protected": protected}, b"{}", signer, registry=ACME_JWS_REGISTRY
            )
            response = await client.post(path, json=envelope)
            assert response.status_code == status, response.text
