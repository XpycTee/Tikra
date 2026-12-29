from pathlib import Path
from urllib.parse import urlparse

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from tikra.core.config import Settings
from tikra.core.exceptions import AcmeError, register_exception_handlers
from tikra.core.rate_limit import consume_rate_limit, enforce_rate_limit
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
