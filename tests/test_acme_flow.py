import asyncio
from contextlib import asynccontextmanager
import base64
from datetime import datetime, timedelta, timezone
import json
import logging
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
from joserfc.jwk import ECKey, OctKey, generate_key
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

import tikra.api.routes as routes_module
from tikra.api.routes import router
from tikra.core.config import Settings
from tikra.core.eab import EabProfile, EabProfileStore, load_eab_profiles
from tikra.core.exceptions import AcmeError, register_exception_handlers
from tikra.core.logging import (
    KeyValueFormatter,
    configure_logging,
    request_logging_middleware,
)
from tikra.core.security import ACME_JWS_REGISTRY, EAB_JWS_REGISTRY, NonceManager
from tikra.db.models import Account, Authorization, Order
from tikra.db.session import create_db_engine, init_db
from tikra.services.mikrotik import (
    DummyCAProvider,
    RouterOSCertificateConflictError,
    SigningResult,
)


@pytest_asyncio.fixture
async def acme_client(tmp_path: Path) -> tuple[AsyncClient, FastAPI]:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        allowed_domains=("*.example.test",),
        debug=True,
        rate_limit_ip_global=1000,
        rate_limit_account_global=1000,
        rate_limit_ip_mutating=1000,
        rate_limit_account_mutating=1000,
        rate_limit_ip_sensitive=1000,
        rate_limit_account_sensitive=1000,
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

    @app.middleware("http")
    async def log_requests(request, call_next):
        return await request_logging_middleware(request, call_next)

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
    alg: str = "ES256",
) -> dict[str, str]:
    protected: dict[str, object] = {
        "alg": alg,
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
        algorithms=[alg],
        registry=ACME_JWS_REGISTRY,
    )


def _signed_key_change_inner_jws(
    app: FastAPI,
    new_key: ECKey,
    payload: dict[str, object],
    *,
    url: str | None = None,
    include_nonce: bool = False,
    include_kid: bool = False,
) -> dict[str, str]:
    protected: dict[str, object] = {
        "alg": "ES256",
        "jwk": new_key.as_dict(private=False),
        "url": url or app.state.settings.build_url("/key-change"),
    }
    if include_nonce:
        protected["nonce"] = app.state.nonce_manager.generate()
    if include_kid:
        protected["kid"] = app.state.settings.build_url("/account/1")

    return jws.serialize_json(
        {"protected": protected},
        json.dumps(payload).encode(),
        new_key,
        algorithms=["ES256"],
        registry=ACME_JWS_REGISTRY,
    )


async def _post_key_change(
    client: AsyncClient,
    app: FastAPI,
    old_key: ECKey,
    new_key: ECKey,
    account_url: str,
    *,
    inner_payload: dict[str, object] | None = None,
    inner_url: str | None = None,
    include_nonce: bool = False,
    include_kid: bool = False,
) -> httpx.Response:
    inner = _signed_key_change_inner_jws(
        app,
        new_key,
        inner_payload
        if inner_payload is not None
        else {
            "account": account_url,
            "oldKey": old_key.as_dict(private=False),
        },
        url=inner_url,
        include_nonce=include_nonce,
        include_kid=include_kid,
    )
    envelope = _signed_request(
        app,
        "/key-change",
        old_key,
        json.dumps(inner).encode(),
        account_url=account_url,
    )
    return await client.post(
        "/key-change",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )


def _make_eab(
    app: FastAPI,
    key: ECKey,
    hmac_key: bytes,
    *,
    kid: str | None = None,
) -> dict[str, str]:
    return jws.serialize_json(
        {
            "protected": {
                "alg": "HS256",
                "kid": kid or app.state.settings.eab_kid,
                "url": app.state.settings.build_url("/new-acct"),
            }
        },
        json.dumps(key.as_dict(private=False)).encode(),
        OctKey.import_key(hmac_key),
        algorithms=["HS256"],
        registry=EAB_JWS_REGISTRY,
    )


def _enable_profiles_eab(
    app: FastAPI,
    profiles: tuple[EabProfile, ...],
    *,
    skip_validation: bool = False,
    config_path: Path | None = None,
) -> None:
    app.state.settings = Settings(
        base_url=app.state.settings.base_url,
        data_dir=app.state.settings.data_dir,
        allowed_domains=app.state.settings.allowed_domains,
        eab_required=True,
        eab_profiles=profiles,
        eab_config_path=config_path,
        skip_validation=skip_validation,
        debug=True,
        rate_limit_ip_global=1000,
        rate_limit_account_global=1000,
        rate_limit_ip_mutating=1000,
        rate_limit_account_mutating=1000,
        rate_limit_ip_sensitive=1000,
        rate_limit_account_sensitive=1000,
    )
    app.state.eab_profile_store = EabProfileStore(config_path, profiles)
    app.state.eab_profile_store_settings = app.state.settings


def _enable_eab(app: FastAPI, *, skip_validation: bool = False) -> bytes:
    hmac_key = b"test-eab-secret-that-is-long-enough"
    app.state.settings = Settings(
        base_url=app.state.settings.base_url,
        data_dir=app.state.settings.data_dir,
        allowed_domains=app.state.settings.allowed_domains,
        eab_required=True,
        eab_kid="test-account-key",
        eab_hmac_key=_b64url(hmac_key),
        skip_validation=skip_validation,
        debug=True,
        rate_limit_ip_global=1000,
        rate_limit_account_global=1000,
        rate_limit_ip_mutating=1000,
        rate_limit_account_mutating=1000,
        rate_limit_ip_sensitive=1000,
        rate_limit_account_sensitive=1000,
    )
    return hmac_key


async def _create_account(
    client: AsyncClient,
    app: FastAPI,
    key: ECKey,
) -> str:
    envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"contact": ["mailto:admin@example.test"]}).encode(),
    )
    response = await client.post(
        "/new-acct",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert response.status_code == 201, response.text
    return response.headers["Location"]


async def _create_account_with_eab(
    client: AsyncClient,
    app: FastAPI,
    key: ECKey,
    hmac_key: bytes,
    *,
    kid: str | None = None,
) -> str:
    payload = {
        "contact": ["mailto:admin@example.test"],
        "externalAccountBinding": _make_eab(app, key, hmac_key, kid=kid),
    }
    envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps(payload).encode(),
    )
    response = await client.post(
        "/new-acct",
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


def _make_csr(
    domain: str,
    private_key: ec.EllipticCurvePrivateKey | None = None,
) -> bytes:
    key = private_key or ec.generate_private_key(ec.SECP256R1())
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
        "/new-order",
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

    leaf_certificate = x509.load_pem_x509_certificate(certificate_response.content)
    certificate_payload = {
        "certificate": _b64url(
            leaf_certificate.public_bytes(serialization.Encoding.DER)
        )
    }
    revocation_response = await _post_as_account(
        client,
        app,
        "/revoke-cert",
        key,
        account_url,
        certificate_payload,
    )
    assert revocation_response.status_code == 200
    assert not revocation_response.content


@pytest.mark.asyncio
async def test_concurrent_finalize_calls_ca_once_and_keeps_certificate(
    acme_client: tuple[AsyncClient, FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    async with app.state.session_factory() as session:
        account = await session.scalar(select(Account))
        assert account is not None
        order = Order(
            account=account,
            status="ready",
            identifiers=[{"type": "dns", "value": "www.example.test"}],
            expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
            authorizations=[
                Authorization(
                    identifier_type="dns",
                    identifier_value="www.example.test",
                    status="valid",
                    expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
                )
            ],
        )
        session.add(order)
        await session.commit()
        order_id = order.public_id

    provider = app.state.ca_provider
    both_ready = asyncio.Event()
    release = asyncio.Event()
    reservation_attempts = 0
    original_reserve = routes_module._reserve_order_for_finalization

    async def synchronized_reserve(session, order_id: int) -> bool:
        nonlocal reservation_attempts
        reservation_attempts += 1
        if reservation_attempts == 2:
            both_ready.set()
        await release.wait()
        return await original_reserve(session, order_id)

    monkeypatch.setattr(
        routes_module, "_reserve_order_for_finalization", synchronized_reserve
    )

    class DelayedCA:
        calls = 0

        async def sign_csr(self, csr_der: bytes, certificate_name: str, **kwargs):
            self.calls += 1
            return await provider.sign_csr(csr_der, certificate_name, **kwargs)

    delayed_ca = DelayedCA()
    app.state.ca_provider = delayed_ca
    path = f"/order/{order_id}/finalize"
    payload = {"csr": _b64url(_make_csr("www.example.test"))}
    first = asyncio.create_task(
        _post_as_account(client, app, path, key, account_url, payload)
    )
    second = asyncio.create_task(
        _post_as_account(client, app, path, key, account_url, payload)
    )
    await both_ready.wait()
    release.set()
    second_response = await second
    first_response = await first

    responses = [first_response, second_response]
    assert sorted(response.status_code for response in responses) == [200, 403]
    loser = next(response for response in responses if response.status_code == 403)
    assert loser.json()["type"].endswith(":orderNotReady")
    assert reservation_attempts == 2
    assert delayed_ca.calls == 1
    assert next(r for r in responses if r.status_code == 200).json()["status"] == "valid"
    certificate_response = await _post_as_account(
        client, app, f"/cert/{order_id}", key, account_url
    )
    assert certificate_response.status_code == 200
    assert certificate_response.text.count("-----BEGIN CERTIFICATE-----") == 2

@pytest.mark.asyncio
async def test_certificate_key_can_revoke_and_invalid_reason_is_rejected(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    account_key = _new_client_key()
    certificate_private_key = ec.generate_private_key(ec.SECP256R1())
    dummy_provider = app.state.ca_provider

    async with app.state.session_factory() as session:
        account = Account(
            jwk_thumbprint=account_key.thumbprint(),
            jwk_json=json.dumps(account_key.as_dict(private=False)),
            status="valid",
            contact=[],
        )
        order = Order(
            account=account,
            status="processing",
            identifiers=[{"type": "dns", "value": "www.example.test"}],
            expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
        )
        session.add(order)
        await session.commit()

        csr_der = _make_csr("www.example.test", certificate_private_key)
        certificate_name = f"tikra-{order.public_id[:12]}-www.example.test"
        signing_result = await app.state.ca_provider.sign_csr(
            csr_der,
            certificate_name,
        )
        order.certificate_pem = signing_result.chain_pem
        order.status = "valid"
        await session.commit()

    issued_certificate = x509.load_pem_x509_certificate(order.certificate_pem.encode())
    certificate_payload = {
        "certificate": _b64url(
            issued_certificate.public_bytes(serialization.Encoding.DER)
        )
    }
    invalid_reason_response = await client.post(
        "/revoke-cert",
        json=_signed_request(
            app,
            "/revoke-cert",
            account_key,
            json.dumps({**certificate_payload, "reason": 7}).encode(),
        ),
        headers={"Content-Type": "application/jose+json"},
    )
    assert invalid_reason_response.status_code == 400
    assert invalid_reason_response.json()["type"].endswith(":badRevocationReason")

    certificate_key = ECKey.import_key(certificate_private_key)
    wrong_key_response = await client.post(
        "/revoke-cert",
        json=_signed_request(
            app,
            "/revoke-cert",
            account_key,
            json.dumps(certificate_payload).encode(),
        ),
        headers={"Content-Type": "application/jose+json"},
    )
    assert wrong_key_response.status_code == 403
    assert wrong_key_response.json()["type"].endswith(":unauthorized")

    class FailingRevocationCA:
        async def revoke_certificate(self, certificate_name_prefix: str) -> None:
            raise RuntimeError("test revocation failure")

    app.state.ca_provider = FailingRevocationCA()
    failed_revocation = await client.post(
        "/revoke-cert",
        json=_signed_request(
            app,
            "/revoke-cert",
            certificate_key,
            json.dumps(certificate_payload).encode(),
        ),
        headers={"Content-Type": "application/jose+json"},
    )
    assert failed_revocation.status_code == 500
    assert failed_revocation.json()["type"].endswith(":serverInternal")
    assert "test revocation failure" not in failed_revocation.text

    async with app.state.session_factory() as session:
        stored_order = await session.get(Order, order.id)
        assert stored_order is not None
        assert stored_order.revoked_at is None
        assert stored_order.revocation_started_at is None

    app.state.ca_provider = dummy_provider
    revocation_response = await client.post(
        "/revoke-cert",
        json=_signed_request(
            app,
            "/revoke-cert",
            certificate_key,
            json.dumps({**certificate_payload, "reason": 1}).encode(),
        ),
        headers={"Content-Type": "application/jose+json"},
    )
    assert revocation_response.status_code == 200, revocation_response.text

    async with app.state.session_factory() as session:
        stored_order = await session.get(Order, order.id)
        assert stored_order is not None
        assert stored_order.revoked_at is not None


async def test_concurrent_revoke_reserves_only_one_ca_call(
    acme_client: tuple[AsyncClient, FastAPI], monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    kid = await _create_account(client, app, key)
    provider = app.state.ca_provider
    domain = "www.example.test"
    issued = await provider.sign_csr(_make_csr(domain), "tikra-test")
    async with app.state.session_factory() as session:
        order = Order(
            account=await session.scalar(select(Account)), status="valid",
            identifiers=[{"type": "dns", "value": domain}],
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            certificate_pem=issued.chain_pem,
        )
        session.add(order)
        await session.commit()
    leaf = x509.load_pem_x509_certificate(issued.chain_pem.encode())
    payload = {"certificate": _b64url(leaf.public_bytes(serialization.Encoding.DER))}
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def delayed_revoke(prefix: str) -> None:
        calls.append(prefix)
        entered.set()
        await release.wait()

    monkeypatch.setattr(provider, "revoke_certificate", delayed_revoke)
    async with asyncio.timeout(10):
        first = asyncio.create_task(_post_as_account(client, app, "/revoke-cert", key, kid, payload))
        try:
            await entered.wait()
            second = await _post_as_account(client, app, "/revoke-cert", key, kid, payload)
            assert second.status_code == 400
            assert second.json()["type"].endswith(":alreadyRevoked")
        finally:
            release.set()
            assert (await first).status_code == 200
    assert calls == [f"tikra-{order.public_id[:12]}-"]
    async with app.state.session_factory() as session:
        stored = await session.get(Order, order.id)
        assert stored.revoked_at is not None and stored.revocation_started_at is None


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
        "/new-order",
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
        "/new-acct",
        key,
        json.dumps({"contact": ["mailto:admin@example.test"]}).encode(),
    )

    response = await client.post(
        "/new-acct",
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
        "/new-order",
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
        "/new-order",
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

    async def should_not_run(*args, **kwargs) -> None:
        pytest.fail("Terminal authorization triggered another validation")

    for name in ("verify_http01", "verify_dns01", "verify_tls_alpn_01"):
        monkeypatch.setattr(routes_module, name, should_not_run)
    for item in authorization_response.json()["challenges"]:
        path = urlparse(item["url"]).path
        retry = await _post_as_account(client, app, path, key, account_url, {})
        assert retry.status_code == 403 and retry.json()["type"].endswith(":orderNotReady")
    for path in (order_path, authorization_path, challenge_path):
        read = await _post_as_account(client, app, path, key, account_url)
        assert read.json()["status"] == "invalid"
    final = await _post_as_account(
        client, app, order_path + "/finalize", key, account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert final.status_code == 403 and final.json()["type"].endswith(":orderNotReady")


async def test_late_success_cannot_restore_failed_authorization(
    acme_client: tuple[AsyncClient, FastAPI], monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    kid = await _create_account(client, app, key)
    order = await _post_as_account(
        client, app, "/new-order", key, kid,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    auth_path = urlparse(order.json()["authorizations"][0]).path
    authz = await _post_as_account(client, app, auth_path, key, kid)
    paths = {c["type"]: urlparse(c["url"]).path for c in authz.json()["challenges"]}
    entered, release = asyncio.Event(), asyncio.Event()

    async def slow_success(*args) -> None:
        entered.set()
        await release.wait()

    async def fast_failure(*args) -> None:
        raise AcmeError("incorrectResponse", "Failed validation")

    monkeypatch.setattr(routes_module, "verify_http01", slow_success)
    monkeypatch.setattr(routes_module, "verify_tls_alpn_01", fast_failure)
    read = await _post_as_account(client, app, paths["http-01"], key, kid)
    assert read.json()["status"] == "pending" and not entered.is_set()
    async with asyncio.timeout(10):
        slow = asyncio.create_task(_post_as_account(client, app, paths["http-01"], key, kid, {}))
        try:
            await entered.wait()
            fast = await _post_as_account(client, app, paths["tls-alpn-01"], key, kid, {})
            assert fast.status_code == 400
        finally:
            release.set()
        assert (await slow).status_code == 403
    for path in (urlparse(order.headers["location"]).path, auth_path):
        assert (await _post_as_account(client, app, path, key, kid)).json()["status"] == "invalid"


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
        "/new-order",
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


@pytest.mark.asyncio
async def test_authorization_and_challenge_are_not_visible_to_another_account(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    owner_key = _new_client_key()
    owner_url = await _create_account(client, app, owner_key)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        owner_key,
        owner_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert order_response.status_code == 201, order_response.text
    authorization_path = order_response.json()["authorizations"][0].removeprefix(
        "https://ra.example.test"
    )
    authorization_response = await _post_as_account(
        client, app, authorization_path, owner_key, owner_url
    )
    assert authorization_response.status_code == 200
    challenge_path = next(
        challenge["url"].removeprefix("https://ra.example.test")
        for challenge in authorization_response.json()["challenges"]
        if challenge["type"] == "http-01"
    )

    other_key = _new_client_key()
    other_url = await _create_account(client, app, other_key)
    for path in (authorization_path, challenge_path):
        response = await _post_as_account(
            client, app, path, other_key, other_url, {}
        )
        assert response.status_code == 404
        assert response.json()["type"].endswith(":malformed")


@pytest.mark.asyncio
async def test_jws_signature_tampering_is_rejected_without_creating_account(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"contact": []}).encode(),
    )
    envelope["signature"] = _b64url(b"tampered-signature")

    response = await client.post(
        "/new-acct",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )

    assert response.status_code == 400
    assert response.json()["type"].endswith(":malformed")
    async with app.state.session_factory() as session:
        account = await session.scalar(
            select(Account).where(Account.jwk_thumbprint == key.thumbprint())
        )
        assert account is None


@pytest.mark.asyncio
async def test_account_dependency_rejects_malformed_jws_envelopes(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()

    valid_envelope = _signed_request(app, "/new-acct", key, b"{}")
    malformed_protected = dict(valid_envelope)
    malformed_protected["protected"] = _b64url(b"not-json")

    wrong_url = dict(valid_envelope)
    wrong_url_header = json.loads(
        base64.urlsafe_b64decode(
            wrong_url["protected"] + "=" * (-len(wrong_url["protected"]) % 4)
        )
    )
    wrong_url_header["url"] = "https://ra.example.test/other"
    wrong_url["protected"] = _b64url(json.dumps(wrong_url_header).encode())

    bad_nonce = dict(valid_envelope)
    bad_nonce_header = json.loads(
        base64.urlsafe_b64decode(
            bad_nonce["protected"] + "=" * (-len(bad_nonce["protected"]) % 4)
        )
    )
    bad_nonce_header["nonce"] = "not-a-live-nonce"
    bad_nonce["protected"] = _b64url(json.dumps(bad_nonce_header).encode())

    requests = [
        (b"{", {"Content-Type": "application/jose+json"}, "malformed"),
        (
            json.dumps({"protected": "x"}).encode(),
            {"Content-Type": "application/jose+json"},
            "malformed",
        ),
        (
            json.dumps(malformed_protected).encode(),
            {"Content-Type": "application/jose+json"},
            "malformed",
        ),
        (
            json.dumps(wrong_url).encode(),
            {"Content-Type": "application/jose+json"},
            "unauthorized",
        ),
        (
            json.dumps(bad_nonce).encode(),
            {"Content-Type": "application/jose+json"},
            "badNonce",
        ),
        (
            json.dumps(valid_envelope).encode(),
            {"Content-Type": "application/json"},
            "malformed",
        ),
    ]

    for body, headers, error_type in requests:
        response = await client.post("/new-acct", content=body, headers=headers)
        assert response.json()["type"].endswith(f":{error_type}")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("header", "expected_error"),
    [
        ({"alg": "ES256"}, "malformed"),
        ({"alg": "ES256", "kid": "account"}, "malformed"),
        ({"alg": "ES256", "jwk": {"kty": "unsupported"}}, "badPublicKey"),
    ],
)
async def test_new_account_dependency_requires_supported_jwk(
    acme_client: tuple[AsyncClient, FastAPI],
    header: dict[str, object],
    expected_error: str,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    envelope = _signed_request(app, "/new-acct", key, b"{}")
    protected = json.loads(
        base64.urlsafe_b64decode(
            envelope["protected"] + "=" * (-len(envelope["protected"]) % 4)
        )
    )
    protected.pop("jwk", None)
    protected.update(header)
    envelope["protected"] = _b64url(json.dumps(protected).encode())

    response = await client.post(
        "/new-acct",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )

    assert response.json()["type"].endswith(f":{expected_error}")


@pytest.mark.asyncio
async def test_account_dependency_rejects_invalid_kid_and_inactive_accounts(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()

    for kid in (
        "https://attacker.example/account/1",
        "https://ra.example.test/account/not-an-id",
        "https://ra.example.test/account/999999",
    ):
        envelope = _signed_request(app, "/new-order", key, b"", account_url=kid)
        response = await client.post(
            "/new-order",
            json=envelope,
            headers={"Content-Type": "application/jose+json"},
        )
        assert response.json()["type"].endswith(":accountDoesNotExist")

    account_url = await _create_account(client, app, key)
    account_public_id = account_url.rsplit("/", maxsplit=1)[-1]
    async with app.state.session_factory() as session:
        account = await session.scalar(
            select(Account).where(Account.public_id == account_public_id)
        )
        assert account is not None
        legacy_kid = app.state.settings.build_url(f"/account/{account.id}")

    envelope = _signed_request(app, "/new-order", key, b"", account_url=legacy_kid)
    response = await client.post(
        "/new-order",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert response.json()["type"].endswith(":accountDoesNotExist")

    async with app.state.session_factory() as session:
        account = await session.scalar(
            select(Account).where(Account.public_id == account_public_id)
        )
        assert account is not None
        account.status = "deactivated"
        await session.commit()

    envelope = _signed_request(app, "/new-order", key, b"", account_url=account_url)
    response = await client.post(
        "/new-order",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert response.json()["type"].endswith(":accountDoesNotExist")


@pytest.mark.asyncio
async def test_account_dependency_rejects_jwk_instead_of_kid(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    envelope = _signed_request(app, "/new-order", key, b"")
    protected = json.loads(
        base64.urlsafe_b64decode(
            envelope["protected"] + "=" * (-len(envelope["protected"]) % 4)
        )
    )
    protected.pop("jwk", None)
    protected.pop("kid", None)
    protected["jwk"] = key.as_dict(private=False)
    envelope["protected"] = _b64url(json.dumps(protected).encode())

    response = await client.post(
        "/new-order",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )

    assert response.json()["type"].endswith(":malformed")


@pytest.mark.asyncio
async def test_directory_advertises_account_operations_without_eab(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client

    directory = await client.get("/directory")
    assert directory.status_code == 200
    directory_payload = directory.json()
    assert directory_payload["meta"] == {"externalAccountRequired": False}
    assert directory_payload["keyChange"] == app.state.settings.build_url(
        "/key-change"
    )
    assert directory_payload["revokeCert"] == app.state.settings.build_url(
        "/revoke-cert"
    )


@pytest.mark.asyncio
async def test_large_jws_protected_header_is_accepted(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = generate_key("RSA", 2048, private=True)
    envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"contact": []}).encode(),
        alg="RS256",
    )
    assert len(envelope["protected"]) > 512

    response = await client.post(
        "/new-acct",
        json=envelope,
        headers={"Content-Type": "application/jose+json"},
    )

    assert response.status_code == 201, response.text


@pytest.mark.asyncio
async def test_key_change_rolls_over_account_key(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    old_key = _new_client_key()
    new_key = _new_client_key()
    account_url = await _create_account(client, app, old_key)

    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        old_key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert order_response.status_code == 201, order_response.text

    response = await _post_key_change(client, app, old_key, new_key, account_url)
    assert response.status_code == 200, response.text
    assert not response.content

    old_key_response = await _post_as_account(
        client,
        app,
        "/new-order",
        old_key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert old_key_response.status_code == 400
    assert old_key_response.json()["type"].endswith(":malformed")

    new_key_response = await _post_as_account(
        client,
        app,
        "/new-order",
        new_key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "other.example.test"}]},
    )
    assert new_key_response.status_code == 201, new_key_response.text


@pytest.mark.asyncio
async def test_key_change_rejects_existing_account_key(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    first_key = _new_client_key()
    second_key = _new_client_key()
    first_account_url = await _create_account(client, app, first_key)
    second_account_url = await _create_account(client, app, second_key)

    response = await _post_key_change(
        client,
        app,
        first_key,
        second_key,
        first_account_url,
    )

    assert response.status_code == 409
    assert response.headers["Location"] == second_account_url
    assert response.json()["type"].endswith(":malformed")


@pytest.mark.asyncio
async def test_key_change_rejects_invalid_inner_requests(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    old_key = _new_client_key()
    new_key = _new_client_key()
    other_key = _new_client_key()
    account_url = await _create_account(client, app, old_key)

    response = await _post_key_change(
        client,
        app,
        old_key,
        new_key,
        account_url,
        inner_payload={
            "account": account_url,
            "oldKey": other_key.as_dict(private=False),
        },
    )
    assert response.status_code == 403
    assert response.json()["type"].endswith(":unauthorized")

    response = await _post_key_change(
        client,
        app,
        old_key,
        new_key,
        account_url,
        inner_payload={
            "account": app.state.settings.build_url("/account/999"),
            "oldKey": old_key.as_dict(private=False),
        },
    )
    assert response.status_code == 403

    response = await _post_key_change(
        client,
        app,
        old_key,
        new_key,
        account_url,
        inner_url=app.state.settings.build_url("/new-order"),
    )
    assert response.status_code == 403

    response = await _post_key_change(
        client,
        app,
        old_key,
        new_key,
        account_url,
        include_nonce=True,
    )
    assert response.status_code == 400
    assert response.json()["type"].endswith(":malformed")

    response = await _post_key_change(
        client,
        app,
        old_key,
        new_key,
        account_url,
        include_kid=True,
    )
    assert response.status_code == 400
    assert response.json()["type"].endswith(":malformed")

    malformed = await _post_as_account(
        client,
        app,
        "/key-change",
        old_key,
        account_url,
        {"not": "a jws"},
    )
    assert malformed.status_code == 400
    assert malformed.json()["type"].endswith(":malformed")


@pytest.mark.asyncio
async def test_account_registration_requires_valid_eab_and_supports_only_return_existing(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    hmac_key = _enable_eab(app)
    key = _new_client_key()

    directory = await client.get("/directory")
    assert directory.json()["meta"] == {"externalAccountRequired": True}
    assert directory.json()["keyChange"] == app.state.settings.build_url(
        "/key-change"
    )

    missing_binding = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"contact": []}).encode(),
    )
    missing_response = await client.post(
        "/new-acct",
        json=missing_binding,
        headers={"Content-Type": "application/jose+json"},
    )
    assert missing_response.json()["type"].endswith(":externalAccountRequired")

    account_url = await _create_account_with_eab(client, app, key, hmac_key)
    async with app.state.session_factory() as session:
        account = await session.scalar(
            select(Account).where(Account.jwk_thumbprint == key.thumbprint())
        )
        assert account is not None
        assert account.eab_kid == "test-account-key"
    only_existing = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"onlyReturnExisting": True}).encode(),
    )
    existing_response = await client.post(
        "/new-acct",
        json=only_existing,
        headers={"Content-Type": "application/jose+json"},
    )
    assert existing_response.status_code == 200
    assert existing_response.headers["Location"] == account_url

    unknown_key = _new_client_key()
    only_unknown = _signed_request(
        app,
        "/new-acct",
        unknown_key,
        json.dumps({"onlyReturnExisting": True}).encode(),
    )
    unknown_response = await client.post(
        "/new-acct",
        json=only_unknown,
        headers={"Content-Type": "application/jose+json"},
    )
    assert unknown_response.json()["type"].endswith(":accountDoesNotExist")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("identifiers", "expected_error"),
    [
        (None, "malformed"),
        ([], "malformed"),
        ([{"type": "ip", "value": "192.0.2.1"}], "unsupportedIdentifier"),
        ([{"type": "dns"}], "unsupportedIdentifier"),
        ([1], "malformed"),
        ([{"type": "dns", "value": []}], "malformed"),
        ([{"type": "dns", "value": 123}], "malformed"),
    ],
)
async def test_order_rejects_invalid_identifiers(
    acme_client: tuple[AsyncClient, FastAPI],
    identifiers: object,
    expected_error: str,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)

    response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": identifiers},
    )

    assert response.json()["type"].endswith(f":{expected_error}")


async def test_order_canonicalizes_identifiers_and_discards_unknown_fields(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    kid = await _create_account(client, app, key)
    identifiers = [
        {"type": "dns", "value": "WWW.Example.Test", "ignored": True},
        {"type": "dns", "value": "www.example.test"},
        {"type": "dns", "value": "*.example.test"},
    ]
    order = await _post_as_account(client, app, "/new-order", key, kid, {"identifiers": identifiers})
    assert order.status_code == 201
    assert order.json()["identifiers"] == identifiers[1:]
    assert len(order.json()["authorizations"]) == 2
    for value in (" www.example.test", "a_b.example.test", "-x.example.test", "a/1.example.test"):
        response = await _post_as_account(
            client, app, "/new-order", key, kid, {"identifiers": [{"type": "dns", "value": value}]}
        )
        assert response.status_code == 400
        assert response.json()["type"].endswith(":rejectedIdentifier")


async def test_new_account_requires_valid_contacts(acme_client: tuple[AsyncClient, FastAPI]) -> None:
    client, app = acme_client
    key = _new_client_key()
    for contact in (None, {}, "x", [123], ["x"], ["mailto:a@"], ["mailto:x@y?subject=z"],
                    ["mailto:a@a,b@b"], ["mailto:.user@example.test"], ["tel:123"]):
        response = await client.post(
            "/new-acct", headers={"Content-Type": "application/jose+json"},
            json=_signed_request(app, "/new-acct", key, json.dumps({"contact": contact}).encode()),
        )
        assert response.status_code == 400
        error = "unsupportedContact" if contact == ["tel:123"] else "invalidContact"
        assert response.json()["type"].endswith(":" + error)
    async with app.state.session_factory() as session:
        assert await session.scalar(select(Account)) is None


@pytest.mark.asyncio
async def test_wildcard_order_offers_only_dns_challenge(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "*.example.test"}]},
    )

    assert response.status_code == 201
    authorization = await _post_as_account(
        client,
        app,
        response.json()["authorizations"][0].removeprefix(
            "https://ra.example.test"
        ),
        key,
        account_url,
    )
    assert authorization.json()["identifier"]["value"] == "example.test"
    assert authorization.json()["wildcard"] is True
    assert [c["type"] for c in authorization.json()["challenges"]] == ["dns-01"]


@pytest.mark.asyncio
async def test_tls_alpn_challenge_is_verified_once_and_makes_order_ready(
    acme_client: tuple[AsyncClient, FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    authorization = await _post_as_account(
        client,
        app,
        order_response.json()["authorizations"][0].removeprefix(
            "https://ra.example.test"
        ),
        key,
        account_url,
    )
    challenges = authorization.json()["challenges"]
    assert [c["type"] for c in challenges] == ["http-01", "tls-alpn-01", "dns-01"]
    tls_challenge = next(c for c in challenges if c["type"] == "tls-alpn-01")
    calls = 0

    async def verify_tls_alpn(domain: str, token: str, thumbprint: str) -> None:
        nonlocal calls
        calls += 1
        assert domain == "www.example.test"
        assert token
        assert thumbprint == key.thumbprint()

    monkeypatch.setattr("tikra.api.routes.verify_tls_alpn_01", verify_tls_alpn)
    challenge_path = tls_challenge["url"].removeprefix("https://ra.example.test")
    for _ in range(2):
        challenge = await _post_as_account(
            client,
            app,
            challenge_path,
            key,
            account_url,
            {},
        )
        assert challenge.status_code == 200, challenge.text
        assert challenge.json()["status"] == "valid"

    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]
    status = await _post_as_account(
        client,
        app,
        f"/order/{order_id}",
        key,
        account_url,
    )
    assert calls == 1
    assert status.json()["status"] == "ready"


@pytest.mark.asyncio
async def test_failed_tls_alpn_challenge_invalidates_authorization_and_order(
    acme_client: tuple[AsyncClient, FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)

    async def challenge_fails(domain: str, token: str, thumbprint: str) -> None:
        raise AcmeError("tls", "TLS handshake failed")

    monkeypatch.setattr("tikra.api.routes.verify_tls_alpn_01", challenge_fails)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    order_path = order_response.headers["Location"].removeprefix(
        "https://ra.example.test"
    )
    authorization_path = order_response.json()["authorizations"][0].removeprefix(
        "https://ra.example.test"
    )
    authorization_response = await _post_as_account(
        client,
        app,
        authorization_path,
        key,
        account_url,
    )
    tls_challenge = next(
        challenge
        for challenge in authorization_response.json()["challenges"]
        if challenge["type"] == "tls-alpn-01"
    )
    challenge_path = tls_challenge["url"].removeprefix("https://ra.example.test")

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
    assert challenge_response.json()["type"] == "urn:ietf:params:acme:error:tls"
    assert order_status_response.json()["status"] == "invalid"


@pytest.mark.asyncio
async def test_dns_challenge_is_verified_once_and_makes_order_ready(
    acme_client: tuple[AsyncClient, FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    authorization = await _post_as_account(
        client,
        app,
        order_response.json()["authorizations"][0].removeprefix(
            "https://ra.example.test"
        ),
        key,
        account_url,
    )
    dns_challenge = next(
        c for c in authorization.json()["challenges"] if c["type"] == "dns-01"
    )
    calls = 0

    async def verify_dns(domain: str, token: str, thumbprint: str, *, resolvers: tuple[str, ...]) -> None:
        nonlocal calls
        calls += 1
        assert domain == "www.example.test"
        assert token
        assert thumbprint == key.thumbprint()
        assert resolvers == ()

    monkeypatch.setattr("tikra.api.routes.verify_dns01", verify_dns)
    challenge_path = dns_challenge["url"].removeprefix("https://ra.example.test")
    for _ in range(2):
        challenge = await _post_as_account(
            client,
            app,
            challenge_path,
            key,
            account_url,
            {},
        )
        assert challenge.json()["status"] == "valid"

    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]
    status = await _post_as_account(
        client,
        app,
        f"/order/{order_id}",
        key,
        account_url,
    )
    assert calls == 1
    assert status.json()["status"] == "ready"


@pytest.mark.asyncio
async def test_multi_domain_order_becomes_ready_after_last_authorization(
    acme_client: tuple[AsyncClient, FastAPI],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {
            "identifiers": [
                {"type": "dns", "value": "www.example.test"},
                {"type": "dns", "value": "api.example.test"},
            ]
        },
    )
    assert order_response.status_code == 201

    async def verify_http(domain: str, token: str, thumbprint: str) -> None:
        assert domain in {"www.example.test", "api.example.test"}
        assert token
        assert thumbprint == key.thumbprint()

    monkeypatch.setattr("tikra.api.routes.verify_http01", verify_http)

    order_path = order_response.headers["Location"].removeprefix(
        "https://ra.example.test"
    )
    authz_paths = order_response.json()["authorizations"]
    for index, authorization_url in enumerate(authz_paths):
        authorization = await _post_as_account(
            client,
            app,
            authorization_url.removeprefix("https://ra.example.test"),
            key,
            account_url,
        )
        challenge = next(
            c for c in authorization.json()["challenges"] if c["type"] == "http-01"
        )
        response = await _post_as_account(
            client,
            app,
            challenge["url"].removeprefix("https://ra.example.test"),
            key,
            account_url,
            {},
        )
        assert response.json()["status"] == "valid"
        order_status = await _post_as_account(
            client,
            app,
            order_path,
            key,
            account_url,
        )
        assert order_status.json()["status"] == (
            "ready" if index == 1 else "pending"
        )


@pytest.mark.asyncio
async def test_missing_challenge_and_authorization_return_not_found(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    key = _new_client_key()
    account_url = await _create_account(client, app, key)

    for path in ("/challenge/999999", "/authz/999999"):
        response = await _post_as_account(client, app, path, key, account_url, {})
        assert response.status_code == 404
        assert response.json()["type"].endswith(":malformed")


@pytest.mark.asyncio
async def test_skip_validation_eab_order_and_certificate_access(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    hmac_key = _enable_eab(app, skip_validation=True)
    owner_key = _new_client_key()
    owner_url = await _create_account_with_eab(client, app, owner_key, hmac_key)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        owner_key,
        owner_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert order_response.json()["status"] == "ready"

    authorization = await _post_as_account(
        client,
        app,
        order_response.json()["authorizations"][0].removeprefix(
            "https://ra.example.test"
        ),
        owner_key,
        owner_url,
    )
    assert authorization.json()["status"] == "valid"
    assert authorization.json()["challenges"] == []

    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]
    finalized = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        owner_key,
        owner_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert finalized.status_code == 200

    own_certificate = await _post_as_account(
        client,
        app,
        f"/cert/{order_id}",
        owner_key,
        owner_url,
    )
    assert own_certificate.status_code == 200
    for path in (f"/order/{order_id}", f"/cert/{order_id}",
                 urlparse(order_response.json()["authorizations"][0]).path):
        response = await _post_as_account(client, app, path, owner_key, owner_url, {})
        assert response.status_code == 400
        assert response.json()["type"].endswith(":malformed")

    other_key = _new_client_key()
    other_url = await _create_account_with_eab(
        client,
        app,
        other_key,
        hmac_key,
    )
    foreign_certificate = await _post_as_account(
        client,
        app,
        f"/cert/{order_id}",
        other_key,
        other_url,
    )
    assert foreign_certificate.status_code == 404
    assert foreign_certificate.json()["type"].endswith(":malformed")


@pytest.mark.asyncio
async def test_ca_signing_failure_invalidates_order_and_bad_csr_is_reported(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    hmac_key = _enable_eab(app, skip_validation=True)
    key = _new_client_key()
    account_url = await _create_account_with_eab(client, app, key, hmac_key)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]

    missing_csr = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        key,
        account_url,
        {},
    )
    assert missing_csr.json()["type"].endswith(":badCSR")

    missing_order = await _post_as_account(
        client,
        app,
        "/order/999999/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert missing_order.status_code == 404
    assert missing_order.json()["type"].endswith(":malformed")

    bad_csr = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        key,
        account_url,
        {"csr": "not-a-csr"},
    )
    assert bad_csr.json()["type"].endswith(":badCSR")

    class FailingCA:
        async def sign_csr(
            self,
            csr_der: bytes,
            certificate_name: str,
            *,
            validity_days: int | None = None,
        ) -> str:
            raise RuntimeError("test signing failure")

    app.state.ca_provider = FailingCA()
    failed = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert failed.status_code == 500
    assert failed.json()["type"].endswith(":serverInternal")
    assert "test signing failure" not in failed.text

    order_status = await _post_as_account(
        client,
        app,
        f"/order/{order_id}",
        key,
        account_url,
    )
    assert order_status.json()["status"] == "invalid"

    certificate = await _post_as_account(
        client,
        app,
        f"/cert/{order_id}",
        key,
        account_url,
    )
    assert certificate.status_code == 404


@pytest.mark.asyncio
async def test_ca_certificate_conflict_returns_rejected_identifier(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    hmac_key = _enable_eab(app, skip_validation=True)
    key = _new_client_key()
    account_url = await _create_account_with_eab(client, app, key, hmac_key)
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]

    class ConflictingCA:
        async def sign_csr(
            self,
            csr_der: bytes,
            certificate_name: str,
            *,
            validity_days: int | None = None,
        ) -> SigningResult:
            raise RouterOSCertificateConflictError(
                "www.example.test",
                ["manual-cert", "tikra-self-http"],
            )

    app.state.ca_provider = ConflictingCA()
    response = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )

    assert response.status_code == 400
    body = response.json()
    assert body["type"] == "urn:ietf:params:acme:error:rejectedIdentifier"
    assert "manual-cert" not in body["detail"]
    assert "tikra-self-http" not in body["detail"]

    order_status = await _post_as_account(
        client,
        app,
        f"/order/{order_id}",
        key,
        account_url,
    )
    assert order_status.json()["status"] == "invalid"


@pytest.mark.asyncio
async def test_reissuing_certificate_marks_superseded_order_revoked(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    hmac_key = _enable_eab(app, skip_validation=True)
    key = _new_client_key()
    account_url = await _create_account_with_eab(client, app, key, hmac_key)
    identifiers = {"identifiers": [{"type": "dns", "value": "www.example.test"}]}

    first_order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        identifiers,
    )
    first_order_public_id = first_order_response.headers["Location"].rsplit(
        "/", maxsplit=1
    )[-1]
    first_finalize = await _post_as_account(
        client,
        app,
        f"/order/{first_order_public_id}/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert first_finalize.status_code == 200, first_finalize.text
    first_certificate = await _post_as_account(
        client,
        app,
        f"/cert/{first_order_public_id}",
        key,
        account_url,
    )
    assert first_certificate.status_code == 200
    first_leaf = x509.load_pem_x509_certificate(first_certificate.content)

    dummy_provider = app.state.ca_provider
    sign_calls = 0

    class SupersedingCA:
        async def sign_csr(
            self,
            csr_der: bytes,
            certificate_name: str,
            *,
            validity_days: int | None = None,
        ) -> SigningResult:
            nonlocal sign_calls
            sign_calls += 1
            result = await dummy_provider.sign_csr(
                csr_der,
                certificate_name,
                validity_days=validity_days,
            )
            if sign_calls == 1:
                return SigningResult(
                    chain_pem=result.chain_pem,
                    revoked_certificate_names=(
                        f"tikra-{first_order_public_id[:12]}-www.example.test",
                    ),
                )
            return result

    app.state.ca_provider = SupersedingCA()
    second_order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        identifiers,
    )
    second_order_public_id = second_order_response.headers["Location"].rsplit(
        "/", maxsplit=1
    )[-1]
    second_finalize = await _post_as_account(
        client,
        app,
        f"/order/{second_order_public_id}/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert second_finalize.status_code == 200, second_finalize.text

    async with app.state.session_factory() as session:
        superseded_order = await session.scalar(
            select(Order).where(Order.public_id == first_order_public_id)
        )
        assert superseded_order is not None
        assert superseded_order.revoked_at is not None

    revocation_payload = {
        "certificate": _b64url(
            first_leaf.public_bytes(serialization.Encoding.DER)
        )
    }
    repeated_revocation = await _post_as_account(
        client,
        app,
        "/revoke-cert",
        key,
        account_url,
        revocation_payload,
    )
    assert repeated_revocation.status_code == 400
    assert repeated_revocation.json()["type"].endswith(":alreadyRevoked")


@pytest.mark.asyncio
async def test_debug_logs_trace_account_creation_without_exposing_jws_secrets(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    configure_logging("DEBUG")
    logger = logging.getLogger("tikra")

    class RecordingHandler(logging.Handler):
        def __init__(self) -> None:
            super().__init__()
            self.records: list[logging.LogRecord] = []

        def emit(self, record: logging.LogRecord) -> None:
            self.records.append(record)

    handler = RecordingHandler()
    logger.addHandler(handler)
    try:
        key = _new_client_key()
        contact_value = "mailto:log-secret@example.test"
        envelope = _signed_request(
            app,
            "/new-acct",
            key,
            json.dumps({"contact": [contact_value]}).encode(),
        )
        response = await client.post(
            "/new-acct",
            json=envelope,
            headers={"Content-Type": "application/jose+json"},
        )
    finally:
        logger.removeHandler(handler)
        configure_logging("INFO")

    assert response.status_code == 201, response.text
    request_id = response.headers["X-Request-ID"]
    lines = [KeyValueFormatter().format(record) for record in handler.records]
    joined = "\n".join(lines)

    expected_events = [
        "auth.content_type",
        "auth.envelope.json",
        "auth.envelope.fields",
        "auth.jws.protected",
        "auth.jws.url",
        "auth.jws.nonce",
        "auth.header.mode",
        "auth.jwk.import",
        "auth.signature",
        "auth.result",
        "acme.account.created",
        "http.request",
    ]
    cursor = 0
    for event in expected_events:
        for index in range(cursor, len(lines)):
            if f"event={event} " in lines[index]:
                assert f"request_id={request_id}" in lines[index]
                cursor = index + 1
                break
        else:
            pytest.fail(f"Missing ordered log event {event} in:\n{joined}")

    assert "event=auth.result " in joined
    assert "result=ok" in joined
    assert "event=acme.account.created " in joined
    assert "status=201" in joined

    protected_b64 = envelope["protected"]
    protected = json.loads(
        base64.urlsafe_b64decode(
            protected_b64 + "=" * (-len(protected_b64) % 4)
        )
    )
    secrets = [
        protected_b64,
        envelope["payload"],
        envelope["signature"],
        protected["nonce"],
        protected["jwk"]["x"],
        protected["jwk"]["y"],
        key.as_dict(private=True)["d"],
        contact_value,
    ]
    for secret in secrets:
        assert secret not in joined


@pytest.mark.asyncio
async def test_multi_profile_eab_registration_and_existing_account_binding(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    alpha_secret = b"alpha-secret-that-is-long-enough"
    beta_secret = b"beta-secret-that-is-long-enough!"
    alpha = EabProfile(
        kid="alpha",
        hmac_key=_b64url(alpha_secret),
        days_valid=17,
        allowed_domains=("*.profile.test",),
    )
    beta = EabProfile(
        kid="beta",
        hmac_key=_b64url(beta_secret),
        days_valid=60,
        allowed_domains=("www.example.test",),
    )
    _enable_profiles_eab(app, (alpha, beta))
    key = _new_client_key()

    missing_envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"contact": []}).encode(),
    )
    missing = await client.post(
        "/new-acct",
        json=missing_envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert missing.status_code == 403
    assert missing.json()["type"].endswith(":externalAccountRequired")

    unknown_envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps(
            {
                "contact": [],
                "externalAccountBinding": _make_eab(
                    app,
                    key,
                    alpha_secret,
                    kid="unknown",
                ),
            }
        ).encode(),
    )
    unknown = await client.post(
        "/new-acct",
        json=unknown_envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert unknown.status_code == 403
    assert unknown.json()["type"].endswith(":unauthorized")

    wrong_secret_envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps(
            {
                "contact": [],
                "externalAccountBinding": _make_eab(
                    app,
                    key,
                    beta_secret,
                    kid="alpha",
                ),
            }
        ).encode(),
    )
    wrong_secret = await client.post(
        "/new-acct",
        json=wrong_secret_envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert wrong_secret.status_code == 403
    assert wrong_secret.json()["type"].endswith(":unauthorized")

    account_url = await _create_account_with_eab(
        client,
        app,
        key,
        alpha_secret,
        kid="alpha",
    )
    async with app.state.session_factory() as session:
        account = await session.scalar(
            select(Account).where(Account.jwk_thumbprint == key.thumbprint())
        )
        assert account is not None
        assert account.eab_kid == "alpha"

    existing_envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"onlyReturnExisting": True}).encode(),
    )
    existing = await client.post(
        "/new-acct",
        json=existing_envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert existing.status_code == 200
    assert existing.headers["Location"] == account_url

    _enable_profiles_eab(app, (beta,))
    removed_profile_envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"onlyReturnExisting": True}).encode(),
    )
    removed_profile = await client.post(
        "/new-acct",
        json=removed_profile_envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert removed_profile.status_code == 403
    assert removed_profile.json()["type"].endswith(":unauthorized")


@pytest.mark.asyncio
async def test_new_order_uses_profile_domains_and_validity_days(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    alpha_secret = b"alpha-secret-that-is-long-enough"
    beta_secret = b"beta-secret-that-is-long-enough!"
    alpha = EabProfile(
        kid="alpha",
        hmac_key=_b64url(alpha_secret),
        days_valid=17,
        allowed_domains=("*.profile.test",),
    )
    beta = EabProfile(
        kid="beta",
        hmac_key=_b64url(beta_secret),
        allowed_domains=(),
    )
    _enable_profiles_eab(app, (alpha, beta), skip_validation=True)

    alpha_key = _new_client_key()
    alpha_account_url = await _create_account_with_eab(
        client,
        app,
        alpha_key,
        alpha_secret,
        kid="alpha",
    )
    alpha_order = await _post_as_account(
        client,
        app,
        "/new-order",
        alpha_key,
        alpha_account_url,
        {"identifiers": [{"type": "dns", "value": "www.profile.test"}]},
    )
    assert alpha_order.status_code == 201, alpha_order.text
    alpha_order_id = alpha_order.headers["Location"].rsplit("/", maxsplit=1)[-1]
    finalized = await _post_as_account(
        client,
        app,
        f"/order/{alpha_order_id}/finalize",
        alpha_key,
        alpha_account_url,
        {"csr": _b64url(_make_csr("www.profile.test"))},
    )
    assert finalized.status_code == 200, finalized.text
    certificate = await _post_as_account(
        client,
        app,
        f"/cert/{alpha_order_id}",
        alpha_key,
        alpha_account_url,
    )
    assert certificate.status_code == 200
    leaf = x509.load_pem_x509_certificate(certificate.content)
    lifetime = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    assert timedelta(days=17) < lifetime <= timedelta(days=17, minutes=6)

    rejected_global_domain = await _post_as_account(
        client,
        app,
        "/new-order",
        alpha_key,
        alpha_account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert rejected_global_domain.status_code == 400
    assert rejected_global_domain.json()["type"].endswith(":rejectedIdentifier")

    beta_key = _new_client_key()
    beta_account_url = await _create_account_with_eab(
        client,
        app,
        beta_key,
        beta_secret,
        kid="beta",
    )
    inherited_global_domain = await _post_as_account(
        client,
        app,
        "/new-order",
        beta_key,
        beta_account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert inherited_global_domain.status_code == 201, inherited_global_domain.text

    rejected_profile_domain = await _post_as_account(
        client,
        app,
        "/new-order",
        beta_key,
        beta_account_url,
        {"identifiers": [{"type": "dns", "value": "www.profile.test"}]},
    )
    assert rejected_profile_domain.status_code == 400
    assert rejected_profile_domain.json()["type"].endswith(":rejectedIdentifier")


@pytest.mark.asyncio
async def test_profile_removal_hot_reload_blocks_new_order_and_finalize(
    acme_client: tuple[AsyncClient, FastAPI],
    tmp_path: Path,
) -> None:
    client, app = acme_client
    alpha_secret = b"alpha-secret-that-is-long-enough"
    config_path = tmp_path / "eab.yml"
    config_path.write_text(
        f"""
profiles:
  - kid: "alpha"
    hmac_key: "{_b64url(alpha_secret)}"
    days_valid: 30
    allowed_domains:
      - "*.example.test"
""",
        encoding="utf-8",
    )
    profiles = load_eab_profiles(config_path)
    _enable_profiles_eab(
        app,
        profiles,
        skip_validation=True,
        config_path=config_path,
    )
    key = _new_client_key()
    account_url = await _create_account_with_eab(
        client,
        app,
        key,
        alpha_secret,
        kid="alpha",
    )
    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert order_response.status_code == 201, order_response.text
    order_id = order_response.headers["Location"].rsplit("/", maxsplit=1)[-1]

    config_path.write_text("profiles: []\n", encoding="utf-8")
    still_allowed = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert still_allowed.status_code == 201, still_allowed.text

    config_path.write_text(
        """
profiles:
  - kid: "beta"
    hmac_key: "YW5vdGhlciBzZWNyZXQga2V5IGZvciBwcmludGVycyE"
    days_valid: 30
    allowed_domains: []
""",
        encoding="utf-8",
    )
    blocked_finalize = await _post_as_account(
        client,
        app,
        f"/order/{order_id}/finalize",
        key,
        account_url,
        {"csr": _b64url(_make_csr("www.example.test"))},
    )
    assert blocked_finalize.status_code == 403
    assert blocked_finalize.json()["type"].endswith(":unauthorized")

    blocked_new_order = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert blocked_new_order.status_code == 403
    assert blocked_new_order.json()["type"].endswith(":unauthorized")

    config_path.unlink()
    deleted_config_order = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert deleted_config_order.status_code == 403
    assert deleted_config_order.json()["type"].endswith(":unauthorized")


@pytest.mark.asyncio
async def test_existing_account_without_eab_kid_binds_on_valid_eab(
    acme_client: tuple[AsyncClient, FastAPI],
) -> None:
    client, app = acme_client
    alpha_secret = b"alpha-secret-that-is-long-enough"
    key = _new_client_key()
    account_url = await _create_account(client, app, key)
    async with app.state.session_factory() as session:
        account = await session.scalar(
            select(Account).where(Account.jwk_thumbprint == key.thumbprint())
        )
        assert account is not None
        assert account.eab_kid is None

    profile = EabProfile(
        kid="alpha",
        hmac_key=_b64url(alpha_secret),
        allowed_domains=("*.example.test",),
    )
    _enable_profiles_eab(app, (profile,))

    without_eab_envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps({"contact": []}).encode(),
    )
    without_eab = await client.post(
        "/new-acct",
        json=without_eab_envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert without_eab.status_code == 403
    assert without_eab.json()["type"].endswith(":externalAccountRequired")

    with_eab_envelope = _signed_request(
        app,
        "/new-acct",
        key,
        json.dumps(
            {
                "contact": [],
                "externalAccountBinding": _make_eab(
                    app,
                    key,
                    alpha_secret,
                    kid="alpha",
                ),
            }
        ).encode(),
    )
    with_eab = await client.post(
        "/new-acct",
        json=with_eab_envelope,
        headers={"Content-Type": "application/jose+json"},
    )
    assert with_eab.status_code == 200, with_eab.text
    assert with_eab.headers["Location"] == account_url
    async with app.state.session_factory() as session:
        account = await session.scalar(
            select(Account).where(Account.jwk_thumbprint == key.thumbprint())
        )
        assert account is not None
        assert account.eab_kid == "alpha"

    order_response = await _post_as_account(
        client,
        app,
        "/new-order",
        key,
        account_url,
        {"identifiers": [{"type": "dns", "value": "www.example.test"}]},
    )
    assert order_response.status_code == 201, order_response.text
