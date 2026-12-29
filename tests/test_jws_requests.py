import base64
import json
from unittest.mock import AsyncMock
from urllib.parse import urlparse

import pytest
from fastapi import FastAPI, Request
from joserfc import jws
from joserfc.jwk import generate_key

from tikra.api.dependencies import verify_new_account_jws, verify_revocation_jws
from tikra.core.config import Settings
from tikra.core.exceptions import AcmeError
from tikra.core.security import ACME_JWS_REGISTRY, NonceManager


def _request(
    path: str, *, query: bytes = b"", change: dict[str, object] | None = None
) -> Request:
    app = FastAPI()
    app.state.settings = Settings(base_url=urlparse("https://ra.test"), debug=True)
    app.state.nonce_manager = NonceManager()
    key = generate_key("EC", "P-256", private=True)
    protected = {
        "alg": "ES256",
        "url": app.state.settings.build_url(path),
        "nonce": app.state.nonce_manager.generate(),
        "jwk": {**key.as_dict(private=False), "extra": "discard-this"},
    }
    envelope = jws.serialize_json(
        {"protected": protected}, b"{}", key, registry=ACME_JWS_REGISTRY
    )
    if change:
        protected.update(change)
        encoded = base64.urlsafe_b64encode(json.dumps(protected).encode())
        envelope["protected"] = encoded.rstrip(b"=").decode()
    return Request(
        {
            "type": "http",
            "app": app,
            "path": path,
            "query_string": query,
            "headers": [(b"content-type", b"application/jose+json; charset=UTF-8")],
        },
        receive=AsyncMock(return_value={"type": "http.request", "body": json.dumps(envelope).encode()}),
    )


@pytest.fixture(autouse=True)
def skip_rate_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tikra.api.dependencies.enforce_rate_limit", AsyncMock())


async def test_new_account_returns_only_public_parameters_for_storage() -> None:
    verified = await verify_new_account_jws(_request("/new-acct"), AsyncMock())
    assert set(verified.jwk_dict) == {"kty", "crv", "x", "y"}
    assert verified.payload == {}


@pytest.mark.parametrize("path", ["/new-acct", "/revoke-cert"])
@pytest.mark.parametrize(
    "jwk",
    [
        None, [], "secret", {"kty": "oct", "k": "secret"},
        {"kty": "EC", "crv": "secret", "x": "abc", "y": "abc"},
        generate_key("EC", "P-256", private=True).as_dict(private=True),
    ],
)
async def test_embedded_jwk_must_be_public(path: str, jwk: object) -> None:
    request = _request(path, change={"jwk": jwk})
    verify = verify_new_account_jws if path == "/new-acct" else verify_revocation_jws
    with pytest.raises(AcmeError) as error:
        await verify(request, AsyncMock())
    assert error.value.error_type == "badPublicKey"
    assert "secret" not in error.value.detail


@pytest.mark.parametrize(
    ("change", "query", "expected"),
    [
        ({}, b"q=1", "unauthorized"),
        ({"url": "https://ra.test/new-acct?q=1"}, b"q=1", "unauthorized"),
        ({"nonce": []}, b"", "badNonce"),
        ({"alg": []}, b"", "malformed"),
        ({"url": {}}, b"", "malformed"),
    ],
)
async def test_request_header_validation(
    change: dict[str, object], query: bytes, expected: str
) -> None:
    request = _request("/new-acct", query=query, change=change)
    with pytest.raises(AcmeError) as error:
        await verify_new_account_jws(request, AsyncMock())
    assert error.value.error_type == expected
