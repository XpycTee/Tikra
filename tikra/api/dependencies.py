import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, Request
from joserfc.jwk import Key
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tikra.core.exceptions import AcmeError
from tikra.core.logging import log_event
from tikra.core.rate_limit import enforce_rate_limit
from tikra.core.security import (
    import_public_jwk,
    parse_json_object,
    parse_jws_protected,
    verify_jws_signature,
)
from tikra.db.models import Account
from tikra.db.session import get_session

logger = logging.getLogger("tikra.auth")

_PUBLIC_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _extract_account_public_id(kid: object, account_prefix: str) -> str | None:
    if not isinstance(kid, str) or not kid.startswith(account_prefix):
        return None
    public_id = kid.removeprefix(account_prefix)
    if not _PUBLIC_ID_RE.fullmatch(public_id):
        return None
    return public_id


@dataclass
class VerifiedJwsRequest:
    payload: dict[str, Any] | None
    public_key: Key
    jwk_dict: dict[str, Any] | None = None
    account: Account | None = None
    protected_header: dict[str, Any] | None = None


def _log_auth_result(
    mode: str,
    result: str,
    *,
    error_type: str | None = None,
    account_id: int | None = None,
) -> None:
    log_event(
        logger,
        logging.INFO,
        "auth.result",
        mode=mode,
        result=result,
        error_type=error_type,
        account_id=account_id,
    )


def _verify_jws_signature(
    envelope: dict[str, Any],
    public_key: Key,
    *,
    mode: str,
    account_id: int | None = None,
) -> dict[str, Any] | None:
    try:
        payload = verify_jws_signature(envelope, public_key)
    except AcmeError:
        log_event(
            logger,
            logging.DEBUG,
            "auth.signature",
            mode=mode,
            result="failed",
            account_id=account_id,
        )
        raise
    log_event(
        logger,
        logging.DEBUG,
        "auth.signature",
        mode=mode,
        result="ok",
        account_id=account_id,
    )
    return payload


def _rate_limit_category(path: str) -> str | None:
    category: str | None = None
    if "/challenge/" in path or path.endswith("/revoke-cert"):
        category = "sensitive"
    elif path.endswith(("/new-acct", "/new-order", "/key-change")) or "/finalize" in path:
        category = "mutating"
    return category


async def _parse_and_check_envelope(
    request: Request, session: AsyncSession
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Читает JSON-конверт JWS, проверяет Content-Type, URL и сжигает Replay-Nonce."""
    content_type = request.headers.get("content-type", "")
    if content_type.partition(";")[0].strip().lower() != "application/jose+json":
        log_event(logger, logging.DEBUG, "auth.content_type", result="failed")
        raise AcmeError("malformed", "Content-Type must be application/jose+json")
    log_event(logger, logging.DEBUG, "auth.content_type", result="ok")

    envelope = parse_json_object(await request.body())
    log_event(logger, logging.DEBUG, "auth.envelope.json", result="ok")
    protected = parse_jws_protected(envelope)
    log_event(logger, logging.DEBUG, "auth.envelope.fields", result="ok")
    log_event(logger, logging.DEBUG, "auth.jws.protected", result="ok")

    # 1. Сверяем URL внутри JWS с ожидаемым адресом роута (через base_url из настроек)
    settings = request.app.state.settings
    path = request.url.path
    ip = request.client.host if request.client else "unknown"
    category = _rate_limit_category(path)
    if category is not None:
        limit = (
            settings.rate_limit_ip_sensitive
            if category == "sensitive"
            else settings.rate_limit_ip_mutating
        )
        await enforce_rate_limit(
            session,
            f"ip:{category}:{ip}",
            limit,
            settings.rate_limit_window_seconds,
        )
    await enforce_rate_limit(
        session,
        f"ip:global:{ip}",
        settings.rate_limit_ip_global,
        settings.rate_limit_window_seconds,
    )
    expected_url = settings.build_url(request.url.path)
    if request.scope.get("query_string") or protected.get("url") != expected_url:
        log_event(logger, logging.DEBUG, "auth.jws.url", result="failed")
        raise AcmeError("unauthorized", "JWS url mismatch")
    log_event(logger, logging.DEBUG, "auth.jws.url", result="ok")

    # 2. Проверяем и сжигаем одноразовый Nonce
    nonce_manager = request.app.state.nonce_manager
    if not nonce_manager.consume(protected.get("nonce")):
        log_event(logger, logging.DEBUG, "auth.jws.nonce", result="failed")
        raise AcmeError("badNonce", "Invalid or expired Replay-Nonce")
    log_event(logger, logging.DEBUG, "auth.jws.nonce", result="ok")

    return envelope, protected


async def verify_new_account_jws(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> VerifiedJwsRequest:
    """Зависимость для POST /account (ожидает публичный ключ 'jwk' в заголовке)."""
    try:
        envelope, protected = await _parse_and_check_envelope(request, session)
        if "kid" in protected or "jwk" not in protected:
            log_event(
                logger,
                logging.DEBUG,
                "auth.header.mode",
                mode="jwk",
                result="failed",
            )
            raise AcmeError("malformed", "New account request must contain 'jwk' and not 'kid'")
        log_event(logger, logging.DEBUG, "auth.header.mode", mode="jwk", result="ok")

        public_key = import_public_jwk(protected["jwk"])
        jwk_dict = public_key.as_dict(private=False)
        log_event(logger, logging.DEBUG, "auth.jwk.import", result="ok")

        payload = _verify_jws_signature(envelope, public_key, mode="jwk")
    except AcmeError as exc:
        _log_auth_result("jwk", "failed", error_type=exc.error_type)
        raise

    _log_auth_result("jwk", "ok")
    return VerifiedJwsRequest(payload=payload, public_key=public_key, jwk_dict=jwk_dict)


async def verify_account_jws(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> VerifiedJwsRequest:
    """Зависимость для всех остальных ACME POST-запросов (ожидает 'kid' аккаунта)."""
    try:
        envelope, protected = await _parse_and_check_envelope(request, session)

        if "jwk" in protected or "kid" not in protected:
            log_event(
                logger,
                logging.DEBUG,
                "auth.header.mode",
                mode="kid",
                result="failed",
            )
            raise AcmeError("malformed", "Request must contain 'kid' and not 'jwk'")
        log_event(logger, logging.DEBUG, "auth.header.mode", mode="kid", result="ok")

    except AcmeError as exc:
        _log_auth_result("kid", "failed", error_type=exc.error_type)
        raise
    return await _verify_kid(request, session, envelope, protected, mode="kid")


async def _verify_kid(
    request: Request,
    session: AsyncSession,
    envelope: dict[str, Any],
    protected: dict[str, Any],
    *,
    mode: str,
) -> VerifiedJwsRequest:
    account_id: int | None = None
    try:
        kid: str = protected["kid"]
        settings = request.app.state.settings
        account_prefix = settings.build_url("/account/")
        account_public_id = _extract_account_public_id(kid, account_prefix)
        if account_public_id is None:
            log_event(logger, logging.DEBUG, "auth.account.id", result="failed")
            raise AcmeError("accountDoesNotExist", "Malformed account ID in kid")
        log_event(logger, logging.DEBUG, "auth.account.id", result="ok")

        account = await session.scalar(
            select(Account).where(Account.public_id == account_public_id)
        )
        if account is None or account.status != "valid":
            log_event(
                logger,
                logging.DEBUG,
                "auth.account.lookup",
                result="failed",
                account_id=account.id if account is not None else None,
                account_present=account is not None,
                account_status=account.status if account is not None else None,
            )
            raise AcmeError("accountDoesNotExist", "Account not found or inactive")
        account_id = account.id
        log_event(
            logger,
            logging.DEBUG,
            "auth.account.lookup",
            result="ok",
            account_id=account_id,
            account_status=account.status,
        )

        try:
            stored_jwk = json.loads(account.jwk_json)
        except (ValueError, RecursionError):
            raise AcmeError("badPublicKey", "Invalid account JWK") from None
        public_key = import_public_jwk(stored_jwk)
        payload = _verify_jws_signature(
            envelope, public_key, mode=mode, account_id=account_id
        )
        await enforce_rate_limit(
            session,
            f"account:global:{account_id}",
            settings.rate_limit_account_global,
            settings.rate_limit_window_seconds,
        )
        account_category = _rate_limit_category(request.url.path)
        if account_category is not None:
            account_limit = (
                settings.rate_limit_account_sensitive
                if account_category == "sensitive"
                else settings.rate_limit_account_mutating
            )
            await enforce_rate_limit(
                session,
                f"account:{account_category}:{account_id}",
                account_limit,
                settings.rate_limit_window_seconds,
            )
    except AcmeError as exc:
        _log_auth_result(mode, "failed", error_type=exc.error_type, account_id=account_id)
        raise

    _log_auth_result(mode, "ok", account_id=account_id)
    return VerifiedJwsRequest(
        payload=payload,
        public_key=public_key,
        account=account,
        protected_header=protected,
    )


async def verify_revocation_jws(
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> VerifiedJwsRequest:
    """Verify an account-key or certificate-key ACME revocation request."""
    mode = "revocation"
    try:
        envelope, protected = await _parse_and_check_envelope(request, session)
        if ("kid" in protected) == ("jwk" in protected):
            log_event(
                logger,
                logging.DEBUG,
                "auth.header.mode",
                mode="revocation",
                result="failed",
            )
            raise AcmeError(
                "malformed",
                "Revocation request must contain exactly one of 'kid' or 'jwk'",
            )

        if "kid" in protected:
            mode = "revocation_kid"
            log_event(
                logger,
                logging.DEBUG,
                "auth.header.mode",
                mode="revocation_kid",
                result="ok",
            )
            return await _verify_kid(request, session, envelope, protected, mode=mode)

        mode = "revocation_jwk"
        log_event(
            logger,
            logging.DEBUG,
            "auth.header.mode",
            mode="revocation_jwk",
            result="ok",
        )
        public_key = import_public_jwk(protected["jwk"])
        jwk_dict = public_key.as_dict(private=False)
        log_event(logger, logging.DEBUG, "auth.jwk.import", result="ok")

        payload = _verify_jws_signature(envelope, public_key, mode="revocation_jwk")
    except AcmeError as exc:
        if mode != "revocation_kid":
            _log_auth_result(mode, "failed", error_type=exc.error_type)
        raise

    _log_auth_result(mode, "ok")
    return VerifiedJwsRequest(
        payload=payload,
        public_key=public_key,
        jwk_dict=jwk_dict,
    )
