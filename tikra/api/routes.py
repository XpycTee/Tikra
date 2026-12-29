from datetime import datetime, timedelta, timezone
import binascii
import json
import logging
import re
import secrets
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from tikra.api.dependencies import (
    VerifiedJwsRequest,
    verify_account_jws,
    verify_new_account_jws,
    verify_revocation_jws,
)
from tikra.services.checker import (
    is_domain_allowed,
    verify_dns01,
    verify_http01,
    verify_tls_alpn_01,
)
from tikra.core.exceptions import AcmeError
from tikra.core.config import Settings
from tikra.core.domains import normalize_dns_identifier
from tikra.core.eab import EabProfile, EabProfileStore
from tikra.core.logging import log_event
from tikra.core.security import (
    b64url_decode,
    import_public_jwk,
    parse_jws_protected,
    verify_eab,
    verify_key_change_inner_jws,
)
from tikra.core.csr import parse_and_validate_csr
from tikra.db.models import Account, Authorization, Challenge, Order
from tikra.db.session import get_session
from tikra.services.mikrotik import CAProvider, RouterOSCertificateConflictError

router = APIRouter()
logger = logging.getLogger("tikra.acme")
auth_logger = logging.getLogger("tikra.auth")

_REVOCATION_REASONS = {0, 1, 2, 3, 4, 5, 6, 8, 9, 10}


def _require_post_as_get(jws_req: VerifiedJwsRequest) -> None:
    if jws_req.payload is not None:
        raise AcmeError("malformed", "POST-as-GET requires a zero-length payload")


def _validate_contacts(contacts: object) -> None:
    if not isinstance(contacts, list):
        raise AcmeError("invalidContact", "Expected a list of contact URIs")
    for uri in contacts:
        if not isinstance(uri, str) or not uri.isascii():
            raise AcmeError("invalidContact", "Expected an ASCII contact URI")
        scheme, separator, address = uri.partition(":")
        if not separator:
            raise AcmeError("invalidContact", "Missing contact URI scheme")
        if scheme.lower() != "mailto":
            raise AcmeError("unsupportedContact", "Only mailto contacts are supported")
        local, _, domain = address.partition("@")
        if (
            len(address) > 254 or len(local) > 64
            or not re.fullmatch(r"[A-Za-z0-9!$&'*+/=^_`{|}~-]+(?:\.[A-Za-z0-9!$&'*+/=^_`{|}~-]+)*", local)
            or "*" in domain
        ):
            raise AcmeError("invalidContact", "Invalid mailto address")
        try:
            normalize_dns_identifier(domain)
        except ValueError:
            raise AcmeError("invalidContact", "Invalid mailto domain") from None


async def _reserve_order_for_finalization(session: AsyncSession, order_id: int) -> bool:
    reservation = await session.execute(
        update(Order)
        .where(Order.id == order_id, Order.status == "ready")
        .values(status="processing")
    )
    if reservation.rowcount != 1:
        await session.rollback()
        return False
    await session.commit()
    return True


def _current_eab_profiles(request: Request) -> tuple[EabProfile, ...]:
    settings: Settings = request.app.state.settings
    store = getattr(request.app.state, "eab_profile_store", None)
    if (
        store is None
        or getattr(request.app.state, "eab_profile_store_settings", None)
        is not settings
    ):
        store = EabProfileStore(settings.eab_config_path, settings.eab_profiles)
        request.app.state.eab_profile_store = store
        request.app.state.eab_profile_store_settings = settings
    return store.get_profiles()


def _find_eab_profile(
    profiles: tuple[EabProfile, ...],
    kid: str,
) -> EabProfile | None:
    for profile in profiles:
        if profile.kid == kid:
            return profile
    return None


def _verify_eab_with_profiles(
    eab_envelope: object,
    settings: Settings,
    profiles: tuple[EabProfile, ...],
    client_jwk_thumbprint: str,
) -> EabProfile:
    protected = parse_jws_protected(eab_envelope)
    if protected.get("alg") != "HS256":
        raise AcmeError("badSignatureAlgorithm", "EAB must use HS256")
    kid = protected.get("kid")
    if not isinstance(kid, str) or not kid:
        raise AcmeError("unauthorized", "Unknown EAB key identifier")
    profile = _find_eab_profile(profiles, kid)
    if profile is None:
        raise AcmeError("unauthorized", "Unknown EAB key identifier")
    verify_eab(
        eab_envelope=eab_envelope,
        expected_kid=profile.kid,
        hmac_key_b64=profile.hmac_key,
        expected_url=settings.build_url("/new-acct"),
        client_jwk_thumbprint=client_jwk_thumbprint,
    )
    return profile


@router.get("/livez")
async def livez() -> JSONResponse:
    """Report that the process is alive."""
    return JSONResponse(
        status_code=200,
        media_type="application/json",
        content={"status": "ok"},
    )


@router.get("/readyz")
async def readyz(request: Request) -> JSONResponse:
    """Report readiness, including RouterOS connectivity."""
    ca_provider: CAProvider = request.app.state.ca_provider
    try:
        healthy, output = await ca_provider.check_health()
    except Exception:
        healthy, output = False, None

    check: dict[str, str] = {"status": "pass" if healthy else "fail"}
    if not healthy:
        check["output"] = (
            output if output and re.fullmatch(r"HTTP [45]\d\d|connection refused", output)
            else "unavailable"
        )

    return JSONResponse(
        status_code=200 if healthy else 503,
        media_type="application/health+json",
        content={
            "status": "pass" if healthy else "fail",
            "checks": {"mikrotik": check},
        },
    )


@router.get('/directory')
async def get_directory(request: Request) -> dict:
    """Return the ACME directory resource (RFC 8555 Section 7.1.1)."""
    settings: Settings = request.app.state.settings

    payload: dict = {
        "newNonce": settings.build_url("/new-nonce"),
        "newAccount": settings.build_url("/new-acct"),
        "newOrder": settings.build_url("/new-order"),
        "revokeCert": settings.build_url("/revoke-cert"),
        "keyChange": settings.build_url("/key-change"),
        "meta": {
            "externalAccountRequired": settings.eab_required,
        },
    }

    return payload


@router.head("/new-nonce", status_code=200)
async def head_nonce() -> Response:
    """Issue a fresh Replay-Nonce header via HEAD (RFC 8555 Section 7.2)."""
    return Response(status_code=200)


@router.get("/new-nonce", status_code=204)
async def get_nonce() -> Response:
    """Issue a fresh Replay-Nonce header via GET (RFC 8555 Section 7.2)."""
    return Response(status_code=204)


@router.post("/new-acct")
async def post_account(
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_new_account_jws),
    session: AsyncSession = Depends(get_session),
) -> JSONResponse:
    settings = request.app.state.settings
    payload = jws_req.payload
    if payload is None:
        raise AcmeError("malformed", "Account registration requires a JSON object")
    _validate_contacts(payload.get("contact", []))
    for field in ("onlyReturnExisting", "termsOfServiceAgreed"):
        if field in payload and not isinstance(payload[field], bool):
            raise AcmeError("malformed", f"Expected a boolean for {field}")
    thumbprint = jws_req.public_key.thumbprint()

    existing = await session.scalar(
        select(Account).where(Account.jwk_thumbprint == thumbprint)
    )
    profiles = _current_eab_profiles(request) if settings.eab_required else ()
    if existing is not None:
        if settings.eab_required:
            if existing.eab_kid is not None:
                if _find_eab_profile(profiles, existing.eab_kid) is None:
                    log_event(
                        auth_logger,
                        logging.INFO,
                        "auth.eab.result",
                        result="failed",
                        error_type="unauthorized",
                    )
                    raise AcmeError(
                        "unauthorized",
                        "The EAB profile for this account is no longer active",
                    )
            else:
                eab_envelope = payload.get("externalAccountBinding")
                if not eab_envelope:
                    log_event(
                        auth_logger,
                        logging.INFO,
                        "auth.eab.result",
                        result="failed",
                        error_type="externalAccountRequired",
                    )
                    raise AcmeError(
                        "externalAccountRequired",
                        "External Account Binding is required",
                    )
                try:
                    profile = _verify_eab_with_profiles(
                        eab_envelope,
                        settings,
                        profiles,
                        thumbprint,
                    )
                except AcmeError as exc:
                    log_event(
                        auth_logger,
                        logging.INFO,
                        "auth.eab.result",
                        result="failed",
                        error_type=exc.error_type,
                    )
                    raise
                existing.eab_kid = profile.kid
                await session.commit()
                await session.refresh(existing)
                log_event(
                    logger,
                    logging.INFO,
                    "acme.account.eab_bound",
                    account_id=existing.id,
                    eab_kid=profile.kid,
                )
        log_event(
            logger,
            logging.INFO,
            "acme.account.found",
            account_id=existing.id,
            status=existing.status,
        )
        return JSONResponse(
            status_code=200,
            headers={"Location": settings.build_url(f"/account/{existing.public_id}")},
            content={
                "status": existing.status,
                "contact": existing.contact,
                "orders": settings.build_url(f"/account/{existing.public_id}/orders"),
            },
        )

    if payload.get("onlyReturnExisting"):
        raise AcmeError("accountDoesNotExist", "Account does not exist")

    eab_profile: EabProfile | None = None
    if settings.eab_required:
        eab_envelope = payload.get("externalAccountBinding")
        if not eab_envelope:
            log_event(
                auth_logger,
                logging.INFO,
                "auth.eab.result",
                result="failed",
                error_type="externalAccountRequired",
            )
            raise AcmeError("externalAccountRequired", "External Account Binding is required")
        try:
            eab_profile = _verify_eab_with_profiles(
                eab_envelope,
                settings,
                profiles,
                thumbprint,
            )
        except AcmeError as exc:
            log_event(
                auth_logger,
                logging.INFO,
                "auth.eab.result",
                result="failed",
                error_type=exc.error_type,
            )
            raise
        log_event(
            auth_logger,
            logging.INFO,
            "auth.eab.result",
            result="ok",
        )

    account = Account(
        jwk_thumbprint=thumbprint,
        jwk_json=json.dumps(jws_req.jwk_dict),
        status="valid",
        contact=payload.get("contact", []),
        eab_kid=eab_profile.kid if eab_profile is not None else None,
    )
    session.add(account)
    await session.commit()
    await session.refresh(account)

    log_event(
        logger,
        logging.INFO,
        "acme.account.created",
        account_id=account.id,
        status=account.status,
        eab=settings.eab_required,
    )
    return JSONResponse(
        status_code=201,
        headers={"Location": settings.build_url(f"/account/{account.public_id}")},
        content={
            "status": account.status,
            "contact": account.contact,
            "orders": settings.build_url(f"/account/{account.public_id}/orders"),
        },
    )


@router.post("/key-change")
async def key_change(
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> Response:
    """Roll over the account key (RFC 8555 Section 7.3.5)."""
    settings = request.app.state.settings
    account = jws_req.account
    if account is None:
        raise AcmeError("accountDoesNotExist", "Account not found or inactive")

    expected_url = settings.build_url("/key-change")
    if not isinstance(jws_req.payload, dict):
        raise AcmeError("malformed", "Inner keyChange JWS must be a flattened JWS")
    new_key, key_change_payload = verify_key_change_inner_jws(
        jws_req.payload,
        expected_url=expected_url,
    )

    account_url = jws_req.protected_header.get("kid") if jws_req.protected_header else None
    if key_change_payload.get("account") != account_url:
        raise AcmeError("unauthorized", "keyChange account does not match the request account")

    old_key_jwk = key_change_payload.get("oldKey")
    if not isinstance(old_key_jwk, dict):
        raise AcmeError("malformed", "keyChange 'oldKey' must be a JWK object")
    if import_public_jwk(old_key_jwk).thumbprint() != account.jwk_thumbprint:
        raise AcmeError("unauthorized", "keyChange 'oldKey' does not match the account key")

    new_key_public = new_key.as_dict(private=False)
    new_thumbprint = new_key.thumbprint()

    existing = await session.scalar(
        select(Account).where(Account.jwk_thumbprint == new_thumbprint)
    )
    if existing is not None:
        raise AcmeError(
            "malformed",
            "New account key is already associated with an account",
            status_code=409,
            headers={"Location": settings.build_url(f"/account/{existing.public_id}")},
        )

    account.jwk_json = json.dumps(new_key_public)
    account.jwk_thumbprint = new_thumbprint
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        existing = await session.scalar(
            select(Account).where(Account.jwk_thumbprint == new_thumbprint)
        )
        raise AcmeError(
            "malformed",
            "New account key is already associated with an account",
            status_code=409,
            headers=(
                {"Location": settings.build_url(f"/account/{existing.public_id}")}
                if existing is not None
                else None
            ),
        ) from exc

    log_event(
        logger,
        logging.INFO,
        "acme.account.key_changed",
        account_id=account.id,
        status=account.status,
    )
    return Response(status_code=200)


def _format_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_CERTIFICATE_PUBLIC_ID_PREFIX_LENGTH = 12


async def _mark_superseded_orders(
    session: AsyncSession,
    revoked_certificate_names: tuple[str, ...],
    current_order_public_id: str,
) -> None:
    now = datetime.now(timezone.utc)
    for certificate_name in revoked_certificate_names:
        match = re.fullmatch(
            rf"tikra-([0-9a-f]{{{_CERTIFICATE_PUBLIC_ID_PREFIX_LENGTH}}})-(.+)",
            certificate_name,
        )
        if match is None:
            continue
        public_id_prefix = match.group(1)
        superseded_domain = match.group(2).lower()
        candidates = await session.scalars(
            select(Order).where(Order.public_id.startswith(public_id_prefix))
        )
        for superseded_order in candidates:
            if (
                superseded_order.public_id == current_order_public_id
                or superseded_order.revoked_at is not None
                or superseded_order.certificate_pem is None
            ):
                continue
            identifiers = {
                str(identifier.get("value", "")).removeprefix("*.").lower()
                for identifier in superseded_order.identifiers or []
                if isinstance(identifier, dict)
            }
            if superseded_domain not in identifiers:
                continue
            superseded_order.revoked_at = now
            log_event(
                logger,
                logging.INFO,
                "acme.certificate.superseded",
                order_id=superseded_order.id,
                account_id=superseded_order.account_id,
            )


def serialize_challenge(challenge: Challenge, settings: Settings) -> dict:
    data: dict = {
        "type": challenge.type,
        "url": settings.build_url(f"/challenge/{challenge.public_id}"),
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
            settings.build_url(f"/authz/{authz.public_id}") for authz in order.authorizations
        ],
        "finalize": settings.build_url(f"/order/{order.public_id}/finalize"),
    }
    if order.status == "valid" and order.certificate_pem:
        data["certificate"] = settings.build_url(f"/cert/{order.public_id}")
    return data


@router.post("/new-order")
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

    account = jws_req.account
    if settings.eab_required:
        profiles = _current_eab_profiles(request)
        if account is None or not account.eab_kid:
            log_event(
                auth_logger,
                logging.INFO,
                "auth.eab.result",
                result="failed",
                error_type="unauthorized",
            )
            raise AcmeError("unauthorized", "Account has no active EAB profile")
        eab_profile = _find_eab_profile(profiles, account.eab_kid)
        if eab_profile is None:
            log_event(
                auth_logger,
                logging.INFO,
                "auth.eab.result",
                result="failed",
                error_type="unauthorized",
            )
            raise AcmeError("unauthorized", "Account EAB profile is no longer active")
        allowed_domains = (
            eab_profile.effective_allowed_domains or settings.allowed_domains
        )
    else:
        allowed_domains = settings.allowed_domains

    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=24)

    # In skip_validation mode, we immediately create an order in the ready status.
    initial_order_status = "ready" if settings.skip_validation else "pending"
    order = Order(
        account_id=jws_req.account.id,
        status=initial_order_status,
        identifiers=[],
        expires_at=expires,
    )
    domains: set[str] = set()

    for ident in identifiers:
        if not isinstance(ident, dict):
            raise AcmeError("malformed", "Each identifier must be an object")
        if ident.get("type") != "dns" or "value" not in ident:
            raise AcmeError("unsupportedIdentifier", "Only 'dns' identifiers are supported")
        if not isinstance(ident["value"], str):
            raise AcmeError("malformed", "Expected a DNS identifier string")
        try:
            raw_domain = normalize_dns_identifier(ident["value"])
        except ValueError:
            raise AcmeError("rejectedIdentifier", "Invalid DNS identifier") from None
        if raw_domain in domains:
            continue
        if not is_domain_allowed(raw_domain, allowed_domains):
            raise AcmeError("rejectedIdentifier", f"Domain '{raw_domain}' is not in allowed list")
        domains.add(raw_domain)
        order.identifiers.append({"type": "dns", "value": raw_domain})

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
                authz.challenges.append(Challenge(type="tls-alpn-01", token=token, status="pending"))
            authz.challenges.append(Challenge(type="dns-01", token=token, status="pending"))

        order.authorizations.append(authz)

    session.add(order)
    await session.commit()
    await session.refresh(order)

    log_event(
        logger,
        logging.INFO,
        "acme.order.created",
        order_id=order.id,
        account_id=jws_req.account.id,
        status=order.status,
        identifiers=len(domains),
        domains=",".join(sorted(domains)),
    )
    return JSONResponse(
        status_code=201,
        headers={"Location": settings.build_url(f"/order/{order.public_id}")},
        content=serialize_order(order, settings),
    )

@router.post("/order/{public_id}")
async def get_order(
    public_id: str,
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """POST-as-GET for checking order status."""
    order = await session.scalar(
        select(Order).where(
            Order.public_id == public_id,
            Order.account_id == jws_req.account.id,
        )
    )
    if order is None:
        raise AcmeError("malformed", "Order not found", status_code=404)
    _require_post_as_get(jws_req)

    log_event(
        logger,
        logging.DEBUG,
        "acme.order.read",
        order_id=order.id,
        account_id=jws_req.account.id,
        status=order.status,
    )
    return serialize_order(order, request.app.state.settings)

@router.post("/authz/{public_id}")
async def get_authorization(
    public_id: str,
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """POST-as-GET for retrieving the list of challenges by domain."""
    authz = await session.scalar(
        select(Authorization)
        .join(Order)
        .where(
            Authorization.public_id == public_id,
            Order.account_id == jws_req.account.id,
        )
    )
    if authz is None:
        raise AcmeError("malformed", "Authorization not found", status_code=404)
    _require_post_as_get(jws_req)

    log_event(
        logger,
        logging.DEBUG,
        "acme.authorization.read",
        authorization_id=authz.id,
        account_id=jws_req.account.id,
        status=authz.status,
    )
    return serialize_authorization(authz, request.app.state.settings)

@router.post("/challenge/{public_id}")
async def post_challenge(
    public_id: str,
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Starting domain ownership verification (http-01, tls-alpn-01 or dns-01)."""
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
        .where(
            Challenge.public_id == public_id,
            Order.account_id == jws_req.account.id,
        )
    )
    if challenge is None:
        raise AcmeError("malformed", "Challenge not found", status_code=404)

    if jws_req.payload is None or challenge.status == "valid":
        return serialize_challenge(challenge, settings)
    if jws_req.payload:
        raise AcmeError("malformed", "Challenge acknowledgement must be an empty object")
    authz = challenge.authorization
    order = authz.order
    if challenge.status != "pending" or authz.status != "pending" or order.status != "pending":
        raise AcmeError("orderNotReady", "Authorization is no longer pending")
    thumbprint = jws_req.account.jwk_thumbprint
    log_event(
        logger,
        logging.INFO,
        "acme.challenge.validation_started",
        challenge_id=challenge.id,
        authorization_id=authz.id,
        order_id=order.id,
        account_id=jws_req.account.id,
        type=challenge.type,
        domain=authz.identifier_value,
    )
    failure = None
    try:
        if challenge.type == "http-01":
            await verify_http01(authz.identifier_value, challenge.token, thumbprint)
        elif challenge.type == "tls-alpn-01":
            await verify_tls_alpn_01(authz.identifier_value, challenge.token, thumbprint)
        elif challenge.type == "dns-01":
            await verify_dns01(
                authz.identifier_value, challenge.token, thumbprint,
                resolvers=settings.dns_resolvers,
            )
        else:
            raise AcmeError("malformed", "Unknown challenge type")
    except AcmeError as exc:
        failure = exc

    # A concurrent validation can finish while the network check is in flight.
    result = "invalid" if failure else "valid"
    transition = await session.execute(
        update(Authorization)
        .where(
            Authorization.id == authz.id,
            Authorization.status == "pending",
            Authorization.order.has(Order.status == "pending"),
        )
        .values(status=result)
        .execution_options(synchronize_session=False)
    )
    if transition.rowcount != 1:
        await session.refresh(challenge)
        if challenge.status == "valid":
            return serialize_challenge(challenge, settings)
        raise AcmeError("orderNotReady", "Authorization is no longer pending")
    challenge.status = result
    if failure:
        order.status = "invalid"
    else:
        challenge.validated_at = datetime.now(timezone.utc)
        # Read all authorizations under the same SQLite write transaction.
        await session.execute(
            update(Order)
            .where(
                Order.id == order.id,
                Order.status == "pending",
                ~Order.authorizations.any(Authorization.status != "valid"),
            )
            .values(status="ready")
            .execution_options(synchronize_session=False)
        )
    await session.commit()
    log_event(
        logger,
        logging.INFO,
        "acme.challenge.result",
        challenge_id=challenge.id,
        authorization_id=authz.id,
        order_id=order.id,
        account_id=jws_req.account.id,
        type=challenge.type,
        domain=authz.identifier_value,
        result=result,
        error_type=failure.error_type if failure else None,
    )
    if failure:
        raise failure
    return serialize_challenge(challenge, settings)


@router.post("/order/{public_id}/finalize")
async def finalize_order(
    public_id: str,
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
        select(Order).where(
            Order.public_id == public_id,
            Order.account_id == jws_req.account.id,
        )
    )
    if order is None:
        raise AcmeError("malformed", "Order not found", status_code=404)

    if order.status != "ready":
        raise AcmeError("orderNotReady", f"Order status is '{order.status}', expected 'ready'")

    validity_days = settings.certificate_validity_days
    if settings.eab_required:
        profiles = _current_eab_profiles(request)
        account = jws_req.account
        if account is None or not account.eab_kid:
            raise AcmeError("unauthorized", "Account has no active EAB profile")
        eab_profile = _find_eab_profile(profiles, account.eab_kid)
        if eab_profile is None:
            raise AcmeError("unauthorized", "Account EAB profile is no longer active")
        if eab_profile.days_valid is not None:
            validity_days = eab_profile.days_valid

    log_event(
        logger,
        logging.INFO,
        "acme.order.finalize_started",
        order_id=order.id,
        account_id=jws_req.account.id,
        status=order.status,
    )
    expected_domains = [ident["value"] for ident in order.identifiers]
    csr_der = parse_and_validate_csr(csr_b64, expected_domains)
    log_event(
        logger,
        logging.DEBUG,
        "acme.csr.validated",
        order_id=order.id,
        account_id=jws_req.account.id,
        identifiers=len(expected_domains),
    )

    if not await _reserve_order_for_finalization(session, order.id):
        raise AcmeError("orderNotReady", "Order is already being finalized")
    order.status = "processing"

    ca_started_at = time.perf_counter()
    try:
        ca_provider: CAProvider = request.app.state.ca_provider
        certificate_name = (
            f"tikra-{order.public_id[:_CERTIFICATE_PUBLIC_ID_PREFIX_LENGTH]}-"
            f"{order.authorizations[0].identifier_value}"
        )
        log_event(
            logger,
            logging.DEBUG,
            "acme.ca.sign_started",
            order_id=order.id,
            account_id=jws_req.account.id,
            provider=type(ca_provider).__name__,
        )
        signing_result = await ca_provider.sign_csr(
            csr_der,
            certificate_name,
            validity_days=validity_days,
        )
    except RouterOSCertificateConflictError as exc:
        await session.execute(
            update(Order)
            .where(Order.id == order.id, Order.status == "processing")
            .values(status="invalid")
        )
        await session.commit()
        log_event(
            logger,
            logging.WARNING,
            "acme.certificate.issue_failed",
            order_id=order.id,
            account_id=jws_req.account.id,
            reason="ca_certificate_conflict",
            error_type=type(exc).__name__,
            common_name=exc.common_name,
            conflicting_certificates=len(exc.certificate_names),
            duration_ms=round((time.perf_counter() - ca_started_at) * 1000, 1),
        )
        raise AcmeError(
            "rejectedIdentifier",
            "The CA reported a conflicting certificate for the requested identifier",
        ) from exc
    except Exception as exc:
        await session.execute(
            update(Order)
            .where(Order.id == order.id, Order.status == "processing")
            .values(status="invalid")
        )
        await session.commit()
        log_event(
            logger,
            logging.ERROR,
            "acme.certificate.issue_failed",
            order_id=order.id,
            account_id=jws_req.account.id,
            reason="ca_signing_failed",
            error_type=type(exc).__name__,
            duration_ms=round((time.perf_counter() - ca_started_at) * 1000, 1),
        )
        raise AcmeError("serverInternal", "CA signing failed") from exc
    ca_duration_ms = round((time.perf_counter() - ca_started_at) * 1000, 1)
    log_event(
        logger,
        logging.DEBUG,
        "acme.ca.sign_result",
        order_id=order.id,
        account_id=jws_req.account.id,
        provider=type(ca_provider).__name__,
        result="ok",
        duration_ms=ca_duration_ms,
    )

    await _mark_superseded_orders(
        session,
        signing_result.revoked_certificate_names,
        order.public_id,
    )
    completion = await session.execute(
        update(Order)
        .where(Order.id == order.id, Order.status == "processing")
        .values(status="valid", certificate_pem=signing_result.chain_pem)
    )
    if completion.rowcount != 1:
        await session.rollback()
        raise AcmeError("serverInternal", "Order state changed during finalization")
    await session.commit()
    await session.refresh(order)
    log_event(
        logger,
        logging.INFO,
        "acme.certificate.issued",
        order_id=order.id,
        account_id=jws_req.account.id,
        identifiers=len(expected_domains),
        duration_ms=ca_duration_ms,
    )

    return JSONResponse(
        status_code=200,
        headers={"Location": settings.build_url(f"/order/{order.public_id}")},
        content=serialize_order(order, settings),
    )

@router.post("/cert/{public_id}")
async def download_certificate(
    public_id: str,
    jws_req: VerifiedJwsRequest = Depends(verify_account_jws),
    session: AsyncSession = Depends(get_session),
) -> Response:
    """Serve the issued PEM certificate chain via POST-as-GET."""
    order = await session.scalar(
        select(Order).where(
            Order.public_id == public_id,
            Order.account_id == jws_req.account.id,
        )
    )
    if order is None or order.status != "valid" or not order.certificate_pem:
        raise AcmeError("malformed", "Certificate is not available", status_code=404)
    _require_post_as_get(jws_req)

    log_event(
        logger,
        logging.INFO,
        "acme.certificate.downloaded",
        order_id=order.id,
        account_id=jws_req.account.id,
    )
    return Response(
        status_code=200,
        content=order.certificate_pem,
        media_type="application/pem-certificate-chain",
    )


@router.post("/revoke-cert")
async def revoke_certificate(
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_revocation_jws),
    session: AsyncSession = Depends(get_session),
) -> Response:
    """Revoke an issued certificate (RFC 8555 Section 7.6)."""
    payload = jws_req.payload
    if not isinstance(payload, dict):
        raise AcmeError("malformed", "Revocation request payload must be a JSON object")

    encoded_certificate = payload.get("certificate")
    if not isinstance(encoded_certificate, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]+", encoded_certificate
    ):
        raise AcmeError("malformed", "Missing or malformed 'certificate' field")
    try:
        certificate_der = b64url_decode(encoded_certificate)
        certificate = x509.load_der_x509_certificate(certificate_der)
    except (binascii.Error, ValueError) as exc:
        raise AcmeError("malformed", "The 'certificate' field is not a valid DER certificate") from exc

    reason = payload.get("reason")
    if "reason" in payload and (
        isinstance(reason, bool)
        or not isinstance(reason, int)
        or reason not in _REVOCATION_REASONS
    ):
        raise AcmeError("badRevocationReason", "Unsupported certificate revocation reason")

    orders = await session.scalars(
        select(Order).where(Order.certificate_pem.is_not(None))
    )
    log_event(
        logger,
        logging.INFO,
        "acme.certificate.revoke_started",
        account_id=jws_req.account.id if jws_req.account is not None else None,
        actor="account" if jws_req.account is not None else "certificate_key",
        reason=reason,
    )
    order: Order | None = None
    for candidate in orders:
        try:
            issued_certificate = x509.load_pem_x509_certificate(
                candidate.certificate_pem.encode("ascii")
            )
        except (UnicodeEncodeError, ValueError) as exc:
            raise AcmeError(
                "serverInternal",
                "Stored certificate is invalid",
            ) from exc
        if issued_certificate.public_bytes(serialization.Encoding.DER) == certificate_der:
            order = candidate
            break

    if order is None:
        raise AcmeError("unauthorized", "Certificate was not issued by this CA")

    log_event(
        logger,
        logging.DEBUG,
        "acme.certificate.matched",
        order_id=order.id,
        account_id=order.account_id,
    )
    if jws_req.account is not None:
        if order.account_id != jws_req.account.id:
            raise AcmeError("unauthorized", "Account did not issue this certificate")
    else:
        try:
            request_key_der = jws_req.public_key.public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise AcmeError(
                "unauthorized",
                "The JWS key does not match the certificate public key",
            ) from exc
        certificate_key_der = certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if request_key_der != certificate_key_der:
            raise AcmeError(
                "unauthorized",
                "The JWS key does not match the certificate public key",
            )

    # Commit the reservation before network I/O so other SQLite writers can proceed.
    reservation = await session.execute(
        update(Order)
        .where(
            Order.id == order.id,
            Order.revoked_at.is_(None),
            Order.revocation_started_at.is_(None),
        )
        .values(revocation_started_at=datetime.now(timezone.utc))
    )
    if reservation.rowcount != 1:
        await session.rollback()
        raise AcmeError("alreadyRevoked", "Certificate revoked or revocation in progress")
    await session.commit()

    certificate_name_prefix = (
        f"tikra-{order.public_id[:_CERTIFICATE_PUBLIC_ID_PREFIX_LENGTH]}-"
    )
    ca_provider: CAProvider = request.app.state.ca_provider
    ca_started_at = time.perf_counter()
    log_event(
        logger,
        logging.DEBUG,
        "acme.ca.revoke_started",
        order_id=order.id,
        account_id=order.account_id,
        provider=type(ca_provider).__name__,
    )
    try:
        await ca_provider.revoke_certificate(certificate_name_prefix)
    except Exception as exc:
        order.revocation_started_at = None
        await session.commit()
        log_event(
            logger,
            logging.ERROR,
            "acme.certificate.revoke_failed",
            order_id=order.id,
            account_id=order.account_id,
            reason="ca_revocation_failed",
            error_type=type(exc).__name__,
            duration_ms=round((time.perf_counter() - ca_started_at) * 1000, 1),
        )
        raise AcmeError("serverInternal", "CA revocation failed") from exc
    log_event(
        logger,
        logging.DEBUG,
        "acme.ca.revoke_result",
        order_id=order.id,
        account_id=order.account_id,
        provider=type(ca_provider).__name__,
        result="ok",
        duration_ms=round((time.perf_counter() - ca_started_at) * 1000, 1),
    )

    order.revoked_at = datetime.now(timezone.utc)
    order.revocation_started_at = None
    await session.commit()
    log_event(
        logger,
        logging.INFO,
        "acme.certificate.revoked",
        order_id=order.id,
        account_id=order.account_id,
        reason=reason,
    )
    return Response(status_code=200)
