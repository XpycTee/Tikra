from contextlib import asynccontextmanager
import base64
import json
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from joserfc import jws
from joserfc.jwk import ECKey, generate_key
from sqlalchemy.ext.asyncio import async_sessionmaker

from tikra.api.routes import router
from tikra.core.config import Settings
from tikra.core.exceptions import AcmeError, register_exception_handlers
from tikra.core.security import ACME_JWS_REGISTRY, NonceManager
from tikra.db.session import create_db_engine, init_db
from tikra.services.mikrotik import DummyCAProvider


@pytest_asyncio.fixture
async def acme_client(tmp_path: Path) -> tuple[AsyncClient, FastAPI]:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        allowed_domains=("*.example.test",),
    )
    engine = create_db_engine(tmp_path / "tikra.db")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await init_db(engine)
        yield
        await engine.dispose()

    app = FastAPI(lifespan=lifespan)
    app.state.settings = settings
    app.state.nonce_manager = NonceManager()
    app.state.session_factory = session_factory
    app.state.ca_provider = DummyCAProvider()
    register_exception_handlers(app)
    app.include_router(router)

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://ra.example.test",
        ) as client:
            yield client, app


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _new_client_key() -> ECKey:
    return generate_key("EC", "P-256", private=True)


def _signed_request(
    app: FastAPI,
    path: str,
    key: ECKey,
    payload: bytes,
    *,
    account_url: str | None = None,
) -> dict[str, str]:
    protected: dict[str, object] = {
        "alg": "ES256",
        "url": app.state.settings.build_url(path),
        "nonce": app.state.nonce_manager.generate(),
    }
    if account_url is None:
        protected["jwk"] = key.as_dict(private=False)
    else:
        protected["kid"] = account_url

    return jws.serialize_json(
        {"protected": protected},
        payload,
        key,
        algorithms=["ES256"],
        registry=ACME_JWS_REGISTRY,
    )


async def _create_account(
    client: AsyncClient,
    app: FastAPI,
    key: ECKey,
) -> str:
    envelope = _signed_request(
        app,
        "/account",
        key,
        json.dumps({"contact": ["mailto:admin@example.test"]}).encode(),
    )
    response = await client.post(
        "/account",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert response.status_code == 201, response.text
    return response.headers["Location"]


async def _post_as_account(
    client: AsyncClient,
    app: FastAPI,
    path: str,
    key: ECKey,
    account_url: str,
    payload: dict[str, object] | None = None,
) -> httpx.Response:
    envelope = _signed_request(
        app,
        path,
        key,
        json.dumps(payload).encode() if payload is not None else b"",
        account_url=account_url,
    )
    return await client.post(
        path,
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )


def _make_csr(domain: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.DER)


@pytest.mark.asyncio
async def test_acme_order_lifecycle_issues_and_downloads_certificate(
    acme_client: tuple[AsyncClient, FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)

    async def challenge_succeeds(domain: str, token: str, thumbprint: str) -> None:
        assert domain == "www.example.test"
        assert token
        assert thumbprint == key.thumbprint()

    monkeypatch.setattr("tikra.api.routes.verify_http01", challenge_succeeds)

    order_response = await _post_as_account(
        client,
        app,
        "/order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert order_response.status_code == 201, order_response.text
    order = order_response.json()
    assert order["status"] == "pending"
    assert len(order["authorizations"]) == 1

    authorization_path = order["authorizations"][0].removeprefix(
        "https://ra.example.test"
    )
    authorization_response = await _post_as_account(
        client,
        app,
        authorization_path,
        key,
        account_url,
    )
    assert authorization_response.status_code == 200
    authorization = authorization_response.json()
    http_challenge = next(
        challenge
        for challenge in authorization["challenges"]
        if challenge["type"] == "http-01"
    )
    challenge_path = http_challenge["url"].removeprefix("https://ra.example.test")

    challenge_response = await _post_as_account(
        client,
        app,
        challenge_path,
        key,
        account_url,
        {},
    )
    assert challenge_response.status_code == 200, challenge_response.text
    assert challenge_response.json()["status"] == "valid"

    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]
    finalize_response = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert finalize_response.status_code == 200, finalize_response.text
    assert finalize_response.json()["status"] == "valid"
    assert finalize_response.json()["certificate"].endswith(f"/cert/{order_id}")

    certificate_response = await _post_as_account(
        client,
        app,
        f"/cert/{order_id}",
        key,
        account_url,
    )
    assert certificate_response.status_code == 200
    assert certificate_response.headers["content-type"].startswith(
        "application/pem-certificate-chain"
    )
    assert certificate_response.text.count("-----BEGIN CERTIFICATE-----") == 2


@pytest.mark.asyncio
async def test_order_rejects_domain_outside_allowlist(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)

    response = await _post_as_account(
        client,
        app,
        "/order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "outside.invalid"}]},
    )

    assert response.status_code == 400
    assert response.json()["type"] == "urn:ietf:params:acme:error:rejectedIdentifier"


@pytest.mark.asyncio
async def test_account_creation_is_idempotent_for_the_same_key(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    envelope = _signed_request(
        app,
        "/account",
        key,
        json.dumps({"contact": ["mailto:admin@example.test"]}).encode(),
    )

    response = await client.post(
        "/account",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )

    assert response.status_code == 200
    assert response.headers["Location"] == account_url


@pytest.mark.asyncio
async def test_finalize_rejects_order_before_challenges_are_valid(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    order_response = await _post_as_account(
        client,
        app,
        "/order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]

    response = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )

    assert response.status_code == 403
    assert response.json()["type"] == "urn:ietf:params:acme:error:orderNotReady"


@pytest.mark.asyncio
async def test_failed_challenge_invalidates_authorization_and_order(
    acme_client: tuple[AsyncClient, FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)

    async def challenge_fails(domain: str, token: str, thumbprint: str) -> None:
        raise AcmeError("incorrectResponse", "Challenge response did not match")

    monkeypatch.setattr("tikra.api.routes.verify_http01", challenge_fails)
    order_response = await _post_as_account(
        client,
        app,
        "/order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    order_path = order_response.headers["Location"].removeprefix(
        "https://ra.example.test"
    )
    order = order_response.json()
    authorization_path = order["authorizations"][0].removeprefix(
        "https://ra.example.test"
    )
    authorization_response = await _post_as_account(
        client,
        app,
        authorization_path,
        key,
        account_url,
    )
    http_challenge = next(
        challenge
        for challenge in authorization_response.json()["challenges"]
        if challenge["type"] == "http-01"
    )
    challenge_path = http_challenge["url"].removeprefix("https://ra.example.test")

    challenge_response = await _post_as_account(
        client,
        app,
        challenge_path,
        key,
        account_url,
        {},
    )
    order_status_response = await _post_as_account(
        client,
        app,
        order_path,
        key,
        account_url,
    )

    assert challenge_response.status_code == 400
    assert challenge_response.json()["type"] == "urn:ietf:params:acme:error:incorrectResponse"
    assert order_status_response.status_code == 200
    assert order_status_response.json()["status"] == "invalid"


@pytest.mark.asyncio
async def test_order_status_is_not_visible_to_another_account(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    owner_key = _new_client_key()
    owner_url = await _create_account(client, app, owner_key)
    order_response = await _post_as_account(
        client,
        app,
        "/order",
        owner_key,
        owner_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert order_response.status_code == 201, order_response.text

    other_key = _new_client_key()
    other_url = await _create_account(client, app, other_key)
    order_path = order_response.headers["Location"].removeprefix(
        "https://ra.example.test"
    )
    response = await _post_as_account(
        client,
        app,
        order_path,
        other_key,
        other_url,
    )

    assert response.status_code == 404
    assert response.json()["type"] == "urn:ietf:params:acme:error:malformed"
