from datetime import datetime, timedelta, timezone
import json
import secrets

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from tikra.api.dependencies import VerifiedJwsRequest, verify_new_account_jws, verify_account_jws
from tikra.services.checker import is_domain_allowed, verify_dns01, verify_http01
from tikra.services.mikrotik import CAProvider
from tikra.core.exceptions import AcmeError
from tikra.core.config import Settings
from tikra.core.security import verify_eab
from tikra.core.csr import parse_and_validate_csr
from tikra.db.models import Account, Authorization, Challenge, Order
from tikra.db.session import get_session

router = APIRouter()


@router.get('/directory')
async def get_directory(request: Request) -> dict:
    """Return the ACME directory resource (RFC 8555 Section 7.1.1)."""
    settings: Settings = request.app.state.settings

    payload: dict = {
        "newNonce": settings.build_url("/nonce"),
        "newAccount": settings.build_url("/account"),
        "newOrder": settings.build_url("/order"),
    }

    if settings.eab_required:
        payload["meta"] = {
            "externalAccountRequired": True,
        }

    return payload


@router.head("/nonce", status_code=200)
async def head_nonce() -> Response:
    """Issue a fresh Replay-Nonce header via HEAD (RFC 8555 Section 7.2)."""
    return Response(status_code=200)


@router.get("/nonce", status_code=204)
async def get_nonce() -> Response:
    """Issue a fresh Replay-Nonce header via GET (RFC 8555 Section 7.2)."""
    return Response(status_code=204)


@router.post("/account")
async def post_account(
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_new_account_jws),
    session: AsyncSession = Depends(get_session),
) -> JSONResponse:
    settings = request.app.state.settings
    payload = jws_req.payload or {}
    thumbprint = jws_req.public_key.thumbprint()

    existing = await session.scalar(
        select(Account).where(Account.jwk_thumbprint == thumbprint)
    )
    if existing is not None:
        return JSONResponse(
            status_code=200,
            headers={"Location": settings.build_url(f"/account/{existing.id}")},
            content={
                "status": existing.status,
                "contact": existing.contact,
                "orders": settings.build_url(f"/account/{existing.id}/orders"),
            },
        )

    if payload.get("onlyReturnExisting"):
        raise AcmeError("accountDoesNotExist", "Account does not exist")

    if settings.eab_required:
        eab_envelope = payload.get("externalAccountBinding")
        if not eab_envelope:
            raise AcmeError("externalAccountRequired", "External Account Binding is required")
        verify_eab(
            eab_envelope=eab_envelope,
            expected_kid=settings.eab_kid,
            hmac_key_b64=settings.eab_hmac_key,
            expected_url=settings.build_url("/account"),
            client_jwk_thumbprint=thumbprint,
        )

    account = Account(
        jwk_thumbprint=thumbprint,
        jwk_json=json.dumps(jws_req.jwk_dict),
        status="valid",
        contact=payload.get("contact", []),
    )
    session.add(account)
    await session.commit()
    await session.refresh(account)

    return JSONResponse(
        status_code=201,
        headers={"Location": settings.build_url(f"/account/{account.id}")},
        content={
            "status": account.status,
            "contact": account.contact,
            "orders": settings.build_url(f"/account/{account.id}/orders"),
        },
    )


def _format_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def serialize_challenge(challenge: Challenge, settings: Settings) -> dict:
    data: dict = {
        "type": challenge.type,
        "url": settings.build_url(f"/challenge/{challenge.id}"),
        "status": challenge.status,
        "token": challenge.token,
    }
    if challenge.validated_at:
        data["validated"] = _format_ts(challenge.validated_at)
    return data


def serialize_authorization(authz: Authorization, settings: Settings) -> dict:
    data: dict = {
        "identifier": {
            "type": authz.identifier_type,
            "value": authz.identifier_value,
        },
        "status": authz.status,
        "expires": _format_ts(authz.expires_at),
        "challenges": [serialize_challenge(c, settings) for c in authz.challenges],
    }
    if authz.wildcard:
        data["wildcard"] = True
    return data


def serialize_order(order: Order, settings: Settings) -> dict:
    data: dict = {
        "status": order.status,
        "expires": _format_ts(order.expires_at),
        "identifiers": order.identifiers,
        "authorizations": [
            settings.build_url(f"/authz/{authz.id}") for authz in order.authorizations
        ],
        "finalize": settings.build_url(f"/order/{order.id}/finalize"),
    }
    if order.status == "valid" and order.certificate_pem:
        data["certificate"] = settings.build_url(f"/cert/{order.id}")
    return data


@router.post("/order")
async def post_order(
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> JSONResponse:
    settings: Settings = request.app.state.settings
    payload = jws_req.payload or {}
    identifiers = payload.get("identifiers", [])

    if not identifiers or not isinstance(identifiers, list):
        raise AcmeError("malformed", "Order must contain non-empty 'identifiers' list")

    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=24)

    # In skip_validation mode, we immediately create an order in the ready status.
    initial_order_status = "ready" if settings.skip_validation else "pending"
    order = Order(
        account_id=jws_req.account.id,
        status=initial_order_status,
        identifiers=identifiers,
        expires_at=expires,
    )

    for ident in identifiers:
        if ident.get("type") != "dns" or not ident.get("value"):
            raise AcmeError("unsupportedIdentifier", "Only 'dns' identifiers are supported")

        raw_domain: str = ident["value"].strip().lower()
        if not is_domain_allowed(raw_domain, settings.allowed_domains):
            raise AcmeError("rejectedIdentifier", f"Domain '{raw_domain}' is not in allowed list")

        is_wildcard = raw_domain.startswith("*.")
        base_domain = raw_domain.removeprefix("*.")

        authz = Authorization(
            identifier_type="dns",
            identifier_value=base_domain,
            status="valid" if settings.skip_validation else "pending",
            wildcard=is_wildcard,
            expires_at=expires,
        )

        # In standard mode, we create challenges (for wildcards only dns-01 per RFC 8555)
        if not settings.skip_validation:
            token = secrets.token_urlsafe(32)
            if not is_wildcard:
                authz.challenges.append(Challenge(type="http-01", token=token, status="pending"))
            authz.challenges.append(Challenge(type="dns-01", token=token, status="pending"))

        order.authorizations.append(authz)

    session.add(order)
    await session.commit()
    await session.refresh(order)

    return JSONResponse(
        status_code=201,
        headers={"Location": settings.build_url(f"/order/{order.id}")},
        content=serialize_order(order, settings),
    )

@router.post("/order/{order_id}")
async def get_order(
    order_id: int,
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """POST-as-GET for checking order status."""
    order = await session.scalar(
        select(Order).where(Order.id == order_id, Order.account_id == jws_req.account.id)
    )
    if order is None:
        raise AcmeError("malformed", "Order not found", status_code=404)

    return serialize_order(order, request.app.state.settings)

@router.post("/authz/{authz_id}")
async def get_authorization(
    authz_id: int,
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """POST-as-GET for retrieving the list of challenges by domain."""
    authz = await session.scalar(
        select(Authorization)
        .join(Order)
        .where(Authorization.id == authz_id, Order.account_id == jws_req.account.id)
    )
    if authz is None:
        raise AcmeError("malformed", "Authorization not found", status_code=404)

    return serialize_authorization(authz, request.app.state.settings)

@router.post("/challenge/{challenge_id}")
async def post_challenge(
    challenge_id: int,
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Starting domain ownership verification (http-01 or dns-01)."""
    settings: Settings = request.app.state.settings
    challenge = await session.scalar(
        select(Challenge)
        .options(
            selectinload(Challenge.authorization)
            .selectinload(Authorization.order)
            .selectinload(Order.authorizations)
        )
        .join(Authorization)
        .join(Order)
        .where(Challenge.id == challenge_id, Order.account_id == jws_req.account.id)
    )
    if challenge is None:
        raise AcmeError("malformed", "Challenge not found", status_code=404)

    authz = challenge.authorization
    order = authz.order
    thumbprint = jws_req.account.jwk_thumbprint

    if challenge.status != "valid":
        try:
            if challenge.type == "http-01":
                await verify_http01(authz.identifier_value, challenge.token, thumbprint)
            elif challenge.type == "dns-01":
                await verify_dns01(
                    authz.identifier_value,
                    challenge.token,
                    thumbprint,
                    resolvers=settings.dns_resolvers,
                )
        except AcmeError:
            challenge.status = "invalid"
            authz.status = "invalid"
            order.status = "invalid"
            await session.commit()
            raise

        now = datetime.now(timezone.utc)
        challenge.status = "valid"
        challenge.validated_at = now
        authz.status = "valid"

        # If all domains in the order are confirmed — move the order to ready
        if all(a.status == "valid" for a in order.authorizations):
            order.status = "ready"

        await session.commit()

    return serialize_challenge(challenge, settings)


@router.post("/order/{order_id}/finalize")
async def finalize_order(
    order_id: int,
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> JSONResponse:
    """Validate CSR, issue the certificate via CA provider, and transition order to valid."""
    settings: Settings = request.app.state.settings
    payload = jws_req.payload or {}
    csr_b64 = payload.get("csr")

    if not csr_b64 or not isinstance(csr_b64, str):
        raise AcmeError("badCSR", "Missing 'csr' field in finalize payload")

    order = await session.scalar(
        select(Order).where(Order.id == order_id, Order.account_id == jws_req.account.id)
    )
    if order is None:
        raise AcmeError("malformed", "Order not found", status_code=404)

    if order.status != "ready":
        raise AcmeError("orderNotReady", f"Order status is '{order.status}', expected 'ready'")

    expected_domains = [ident["value"] for ident in order.identifiers]
    csr_der = parse_and_validate_csr(csr_b64, expected_domains)

    order.status = "processing"
    await session.commit()

    try:
        ca_provider: CAProvider = request.app.state.ca_provider
        cert_chain_pem = await ca_provider.sign_csr(csr_der)
    except Exception as exc:
        order.status = "invalid"
        await session.commit()
        raise AcmeError("serverInternal", f"CA signing failed: {exc}") from exc

    order.certificate_pem = cert_chain_pem
    order.status = "valid"
    await session.commit()
    await session.refresh(order)

    return JSONResponse(
        status_code=200,
        headers={"Location": settings.build_url(f"/order/{order.id}")},
        content=serialize_order(order, settings),
    )

@router.post("/cert/{order_id}")
async def download_certificate(
    order_id: int,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> Response:
    """Serve the issued PEM certificate chain via POST-as-GET."""
    order = await session.scalar(
        select(Order).where(Order.id == order_id, Order.account_id == jws_req.account.id)
    )
    if order is None or order.status != "valid" or not order.certificate_pem:
        raise AcmeError("malformed", "Certificate is not available", status_code=404)

    return Response(
        status_code=200,
        content=order.certificate_pem,
        media_type="application/pem-certificate-chain",
    )
