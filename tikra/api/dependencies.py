import json
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, Request
from joserfc.jwk import Key, import_key
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tikra.core.exceptions import AcmeError
from tikra.core.security import b64url_decode, verify_jws_signature
from tikra.db.models import Account
from tikra.db.session import get_session


@dataclass
class VerifiedJwsRequest:
    payload: dict[str, Any] | None
    public_key: Key
    jwk_dict: dict[str, Any] | None = None
    account: Account | None = None


async def _parse_and_check_envelope(request: Request) -> tuple[dict[str, Any], dict[str, Any]]:
    """Читает JSON-конверт JWS, проверяет Content-Type, URL и сжигает Replay-Nonce."""
    content_type = request.headers.get("content-type", "")
    if not content_type.startswith("application/jose+json"):
        raise AcmeError("malformed", "Content-Type must be application/jose+json")

    try:
        envelope = await request.json()
    except Exception as exc:
        raise AcmeError("malformed", "Invalid JSON body") from exc

    if not isinstance(envelope, dict) or not {"protected", "payload", "signature"}.issubset(envelope):
        raise AcmeError("malformed", "Missing required JWS fields")

    try:
        protected = json.loads(b64url_decode(envelope["protected"]))
    except Exception as exc:
        raise AcmeError("malformed", "Cannot decode JWS protected header") from exc

    # 1. Сверяем URL внутри JWS с ожидаемым адресом роута (через base_url из настроек)
    settings = request.app.state.settings
    expected_url = settings.build_url(request.url.path)
    if protected.get("url") != expected_url:
        raise AcmeError("unauthorized", f"JWS url mismatch: expected {expected_url}")

    # 2. Проверяем и сжигаем одноразовый Nonce
    nonce_manager = request.app.state.nonce_manager
    if not nonce_manager.consume(protected.get("nonce")):
        raise AcmeError("badNonce", "Invalid or expired Replay-Nonce")

    return envelope, protected


async def verify_new_account_jws(request: Request) -> VerifiedJwsRequest:
    """Зависимость для POST /account (ожидает публичный ключ 'jwk' в заголовке)."""
    envelope, protected = await _parse_and_check_envelope(request)

    if "kid" in protected or "jwk" not in protected:
        raise AcmeError("malformed", "New account request must contain 'jwk' and not 'kid'")

    jwk_dict = protected["jwk"]
    try:
        public_key = import_key(jwk_dict)
    except Exception as exc:
        raise AcmeError("badPublicKey", f"Unsupported or invalid JWK: {exc}") from exc

    payload = verify_jws_signature(envelope, public_key)
    return VerifiedJwsRequest(payload=payload, public_key=public_key, jwk_dict=jwk_dict)


async def verify_account_jws(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> VerifiedJwsRequest:
    """Зависимость для всех остальных ACME POST-запросов (ожидает 'kid' аккаунта)."""
    envelope, protected = await _parse_and_check_envelope(request)

    if "jwk" in protected or "kid" not in protected:
        raise AcmeError("malformed", "Request must contain 'kid' and not 'jwk'")

    kid: str = protected["kid"]
    settings = request.app.state.settings
    account_prefix = settings.build_url("/account/")

    if not kid.startswith(account_prefix):
        raise AcmeError("accountDoesNotExist", "Invalid account URL in kid")

    try:
        account_id = int(kid.removeprefix(account_prefix))
    except ValueError as exc:
        raise AcmeError("accountDoesNotExist", "Malformed account ID in kid") from exc

    account = await session.scalar(select(Account).where(Account.id == account_id))
    if account is None or account.status != "valid":
        raise AcmeError("accountDoesNotExist", "Account not found or inactive")

    public_key = import_key(json.loads(account.jwk_json))
    payload = verify_jws_signature(envelope, public_key)

    return VerifiedJwsRequest(payload=payload, public_key=public_key, account=account)


async def verify_revocation_jws(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> VerifiedJwsRequest:
    """Verify an account-key or certificate-key ACME revocation request."""
    envelope, protected = await _parse_and_check_envelope(request)
    if ("kid" in protected) == ("jwk" in protected):
        raise AcmeError(
            "malformed",
            "Revocation request must contain exactly one of 'kid' or 'jwk'",
        )

    if "kid" in protected:
        kid = protected["kid"]
        settings = request.app.state.settings
        account_prefix = settings.build_url("/account/")
        if not isinstance(kid, str) or not kid.startswith(account_prefix):
            raise AcmeError("accountDoesNotExist", "Invalid account URL in kid")

        try:
            account_id = int(kid.removeprefix(account_prefix))
        except ValueError as exc:
            raise AcmeError("accountDoesNotExist", "Malformed account ID in kid") from exc

        account = await session.scalar(select(Account).where(Account.id == account_id))
        if account is None or account.status != "valid":
            raise AcmeError("accountDoesNotExist", "Account not found or inactive")

        public_key = import_key(json.loads(account.jwk_json))
        payload = verify_jws_signature(envelope, public_key)
        return VerifiedJwsRequest(
            payload=payload,
            public_key=public_key,
            account=account,
        )

    jwk_dict = protected["jwk"]
    try:
        public_key = import_key(jwk_dict)
    except Exception as exc:
        raise AcmeError("badPublicKey", f"Unsupported or invalid JWK: {exc}") from exc

    payload = verify_jws_signature(envelope, public_key)
    return VerifiedJwsRequest(
        payload=payload,
        public_key=public_key,
        jwk_dict=jwk_dict,
    )
