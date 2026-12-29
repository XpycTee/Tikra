import base64
import json
import logging
import re
import secrets
import time
from typing import Any

from joserfc import jws
from joserfc.jwk import Key, OctKey, import_key
from joserfc.registry import HeaderParameter

from tikra.core.eab import MIN_EAB_HMAC_KEY_BYTES, decode_eab_hmac_key
from tikra.core.exceptions import AcmeError
from tikra.core.logging import log_event

logger = logging.getLogger("tikra.auth")

class NonceManager:
    def __init__(self, ttl_seconds: int = 3600, max_size: int = 10_000) -> None:
        self._nonces: dict[str, float] = {}
        self._ttl = ttl_seconds
        self._max_size = max_size

    def generate(self) -> str:
        now = time.monotonic()
        # Lazy cleanup only when the dictionary overflows (without background tasks)
        if len(self._nonces) >= self._max_size:
            self._cleanup(now)

        token = secrets.token_urlsafe(24)
        self._nonces[token] = now + self._ttl
        return token

    def consume(self, token: str | None) -> bool:
        """Checks and burns the token in a single operation (single-use)."""
        if not isinstance(token, str) or not token:
            return False
        expires_at = self._nonces.pop(token, None)
        if expires_at is None:
            return False
        return time.monotonic() <= expires_at

    def _cleanup(self, now: float) -> None:
        self._nonces = {k: v for k, v in self._nonces.items() if v > now}


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


_ACME_ALGORITHMS = ("ES256", "ES384", "ES512", "RS256", "RS384", "RS512")
_HEADERS = {
    "url": HeaderParameter("ACME request URL", "str", required=True),
    "nonce": HeaderParameter("ACME replay nonce", "str", required=False),
}
ACME_JWS_REGISTRY = jws.JWSRegistry(
    header_registry=_HEADERS, algorithms=_ACME_ALGORITHMS, strict_check_header=False
)
# RouterOS includes a full RSA JWK in new-account protected headers.
ACME_JWS_REGISTRY.max_header_length = 4096
EAB_JWS_REGISTRY = jws.JWSRegistry(header_registry=_HEADERS, algorithms=["HS256"])
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")
_PUBLIC_MEMBERS = {"RSA": ("n", "e"), "EC": ("crv", "x", "y")}
_PRIVATE_MEMBERS = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}


def import_public_jwk(value: object) -> Key:
    """Import only the public key parameters used for ACME signatures."""
    if not isinstance(value, dict) or _PRIVATE_MEMBERS.intersection(value):
        raise AcmeError("badPublicKey", "Expected a public asymmetric JWK")
    kty = value.get("kty")
    if not isinstance(kty, str) or kty not in _PUBLIC_MEMBERS:
        raise AcmeError("badPublicKey", "Unsupported JWK type")
    public = {"kty": kty}
    for field in _PUBLIC_MEMBERS[kty]:
        member = value.get(field)
        if not isinstance(member, str) or not member or not _BASE64URL.fullmatch(member):
            raise AcmeError("badPublicKey", "Invalid public JWK parameter")
        public[field] = member
    try:
        return import_key(public)
    except Exception:
        raise AcmeError("badPublicKey", "Invalid public JWK") from None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Invalid JSON constant")


def parse_json_object(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise AcmeError("malformed", "Invalid JSON") from None
    if not isinstance(value, dict):
        raise AcmeError("malformed", "Expected a JSON object")
    return value


def parse_jws_protected(envelope: object) -> dict[str, Any]:
    if (
        not isinstance(envelope, dict)
        or set(envelope) != {"protected", "payload", "signature"}
        or not all(
            isinstance(value, str) and _BASE64URL.fullmatch(value) and len(value) % 4 != 1
            for value in envelope.values()
        )
        or not envelope["signature"]
        or len(envelope["protected"]) > ACME_JWS_REGISTRY.max_header_length
    ):
        raise AcmeError("malformed", "Expected a flattened JWS with base64url fields")
    protected = parse_json_object(b64url_decode(envelope["protected"]))
    if any(field in protected for field in ("b64", "crit")):
        raise AcmeError("malformed", "Unsupported JWS header extension")
    for field in ("alg", "url", "kid"):
        if field in protected and not isinstance(protected[field], str):
            raise AcmeError("malformed", "Invalid JWS protected header field")
    return protected


def _verify_signature(
    envelope: dict[str, Any], key: Key, registry: jws.JWSRegistry
) -> bytes:
    try:
        return jws.deserialize_json(envelope, key, registry=registry).payload
    except Exception:
        error_type = "unauthorized" if registry is EAB_JWS_REGISTRY else "malformed"
        raise AcmeError(error_type, "JWS signature verification failed") from None


def verify_jws_signature(envelope: dict[str, Any], key: Key) -> dict[str, Any] | None:
    """Return None only for a signed zero-byte POST-as-GET payload."""
    protected = parse_jws_protected(envelope)
    if protected.get("alg") not in _ACME_ALGORITHMS:
        raise AcmeError("badSignatureAlgorithm", "Unsupported ACME signature algorithm")
    payload = _verify_signature(envelope, key, ACME_JWS_REGISTRY)
    return parse_json_object(payload) if payload else None


def verify_key_change_inner_jws(
    envelope: Any,
    *,
    expected_url: str,
) -> tuple[Key, dict[str, Any]]:
    """Verifies the inner JWS of an account key rollover request (RFC 8555 7.3.5)."""
    protected = parse_jws_protected(envelope)
    if "kid" in protected:
        raise AcmeError("malformed", "Inner keyChange JWS must not contain 'kid'")
    if "nonce" in protected:
        raise AcmeError("malformed", "Inner keyChange JWS must omit 'nonce'")
    if "jwk" not in protected:
        raise AcmeError("malformed", "Inner keyChange JWS must contain 'jwk'")
    if protected.get("url") != expected_url:
        raise AcmeError("unauthorized", "Inner keyChange JWS url mismatch")

    new_key = import_public_jwk(protected["jwk"])
    payload = verify_jws_signature(envelope, new_key)
    if payload is None:
        raise AcmeError("malformed", "Inner keyChange payload must be a JSON object")
    if "oldKey" in payload:
        payload["oldKey"] = import_public_jwk(payload["oldKey"]).as_dict(private=False)
    return new_key, payload


def verify_eab(
    eab_envelope: dict[str, Any],
    expected_kid: str,
    hmac_key_b64: str,
    expected_url: str,
    client_jwk_thumbprint: str,
) -> None:
    """Checks External Account Binding (RFC 8555 Section 7.3.4)."""
    eab_protected = parse_jws_protected(eab_envelope)
    if "nonce" in eab_protected or "jwk" in eab_protected:
        raise AcmeError("malformed", "EAB must omit 'nonce' and 'jwk'")
    if eab_protected.get("alg") != "HS256":
        log_event(logger, logging.DEBUG, "auth.eab.algorithm", result="failed")
        raise AcmeError("badSignatureAlgorithm", "EAB must use HS256")
    log_event(logger, logging.DEBUG, "auth.eab.algorithm", result="ok")

    if eab_protected.get("kid") != expected_kid:
        log_event(logger, logging.DEBUG, "auth.eab.kid", result="failed")
        raise AcmeError("unauthorized", "Unknown EAB key identifier")
    log_event(logger, logging.DEBUG, "auth.eab.kid", result="ok")

    if eab_protected.get("url") != expected_url:
        log_event(logger, logging.DEBUG, "auth.eab.url", result="failed")
        raise AcmeError("unauthorized", "EAB url mismatch")
    log_event(logger, logging.DEBUG, "auth.eab.url", result="ok")

    try:
        hmac_key_bytes = decode_eab_hmac_key(hmac_key_b64)
    except ValueError:
        raise AcmeError(
            "unauthorized",
            f"EAB HMAC key must be at least {MIN_EAB_HMAC_KEY_BYTES} bytes",
        ) from None
    hmac_key = OctKey.import_key(hmac_key_bytes)
    payload = _verify_signature(eab_envelope, hmac_key, EAB_JWS_REGISTRY)
    eab_payload = parse_json_object(payload)
    try:
        embedded_key = import_public_jwk(eab_payload)
    except AcmeError:
        raise AcmeError("malformed", "Invalid JWK inside EAB payload") from None
    if embedded_key.thumbprint() != client_jwk_thumbprint:
        log_event(logger, logging.DEBUG, "auth.eab.jwk_match", result="failed")
        raise AcmeError("unauthorized", "EAB JWK does not match account JWK")
    log_event(logger, logging.DEBUG, "auth.eab.jwk_match", result="ok")
