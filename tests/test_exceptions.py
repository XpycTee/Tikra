import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from tikra.core.exceptions import AcmeError, register_exception_handlers


@pytest.mark.asyncio
async def test_acme_error_handler_returns_problem_json() -> None:
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/rate-limited")
    async def rate_limited() -> None:
        raise AcmeError("rateLimited", "Too many requests")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get("/rate-limited")

    assert response.status_code == 429
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json() == {
        "type": "urn:ietf:params:acme:error:rateLimited",
        "detail": "Too many requests",
    }


@pytest.mark.asyncio
async def test_acme_error_handler_respects_explicit_status_code() -> None:
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/not-found")
    async def not_found() -> None:
        raise AcmeError("malformed", "Order not found", status_code=404)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get("/not-found")

    assert response.status_code == 404
    assert response.json()["type"] == "urn:ietf:params:acme:error:malformed"
