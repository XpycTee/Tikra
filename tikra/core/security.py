import base64
import json
import logging
import secrets
import time
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import Key, OctKey, import_key
from joserfc.registry import HeaderParameter

from tikra.core.eab import MIN_EAB_HMAC_KEY_BYTES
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
        if not token:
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


ACME_JWS_REGISTRY = jws.JWSRegistry(
    header_registry={
        "url": HeaderParameter("ACME request URL", "str", required=True),
        "nonce": HeaderParameter("ACME replay nonce", "str", required=False),
    },
    algorithms=["ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "HS256"],
    strict_check_header=False,
)
# RouterOS includes a full RSA JWK in new-account protected headers, which
# exceeds the joserfc default of 512 bytes.
ACME_JWS_REGISTRY.max_header_length = 4096

def verify_jws_signature(envelope: dict[str, Any], key: Key) -> dict[str, Any] | None:
    """Verifies the JWS signature of a conversion and returns the decoded payload (or None for POST-as-GET)."""
    flattened: jws.FlattenedJSONSerialization = {
        "protected": str(envelope["protected"]),
        "payload": str(envelope["payload"]),
        "signature": str(envelope["signature"]),
    }
    
    try:
        jws.deserialize_json(flattened, key, registry=ACME_JWS_REGISTRY)
    except (JoseError, ValueError) as exc:
        raise AcmeError("malformed", f"JWS signature verification failed: {exc}") from exc

    raw_payload = envelope.get("payload", "")
    if not raw_payload:
        return None

    try:
        return json.loads(b64url_decode(raw_payload))
    except (ValueError, json.JSONDecodeError) as exc:
        raise AcmeError("malformed", "Invalid JSON in JWS payload") from exc


def verify_key_change_inner_jws(
    envelope: Any,
    *,
    expected_url: str,
) -> tuple[Key, dict[str, Any]]:
    """Verifies the inner JWS of an account key rollover request (RFC 8555 7.3.5)."""
    if (
        not isinstance(envelope, dict)
        or set(envelope) != {"protected", "payload", "signature"}
        or not all(
            isinstance(envelope.get(field), str)
            for field in ("protected", "payload", "signature")
        )
    ):
        raise AcmeError("malformed", "Inner keyChange JWS must be a flattened JWS")

    try:
        protected = json.loads(b64url_decode(envelope["protected"]))
    except (ValueError, json.JSONDecodeError) as exc:
        raise AcmeError("malformed", "Cannot decode inner keyChange protected header") from exc

    if not isinstance(protected, dict):
        raise AcmeError("malformed", "Inner keyChange protected header must be a JSON object")
    if "kid" in protected:
        raise AcmeError("malformed", "Inner keyChange JWS must not contain 'kid'")
    if "nonce" in protected:
        raise AcmeError("malformed", "Inner keyChange JWS must omit 'nonce'")
    if "jwk" not in protected:
        raise AcmeError("malformed", "Inner keyChange JWS must contain 'jwk'")
    if protected.get("url") != expected_url:
        raise AcmeError("unauthorized", "Inner keyChange JWS url mismatch")

    jwk_dict = protected["jwk"]
    if not isinstance(jwk_dict, dict):
        raise AcmeError("badPublicKey", "Inner keyChange 'jwk' must be a JWK object")
    try:
        new_key = import_key(jwk_dict)
    except Exception as exc:
        raise AcmeError("badPublicKey", f"Unsupported or invalid new account JWK: {exc}") from exc
    if isinstance(new_key, OctKey):
        raise AcmeError("badPublicKey", "Symmetric keys are not supported")

    payload = verify_jws_signature(envelope, new_key)
    if not isinstance(payload, dict):
        raise AcmeError("malformed", "Inner keyChange payload must be a JSON object")
    return new_key, payload


def verify_eab(
    eab_envelope: dict[str, Any],
    expected_kid: str,
    hmac_key_b64: str,
    expected_url: str,
    client_jwk_thumbprint: str,
) -> None:
    """Checks External Account Binding (RFC 8555 Section 7.3.4)."""
    if not isinstance(eab_envelope, dict) or "protected" not in eab_envelope:
        log_event(logger, logging.DEBUG, "auth.eab.format", result="failed")
        raise AcmeError("malformed", "Invalid externalAccountBinding format")
    log_event(logger, logging.DEBUG, "auth.eab.format", result="ok")

    try:
        eab_protected = json.loads(b64url_decode(eab_envelope["protected"]))
    except Exception as exc:
        log_event(logger, logging.DEBUG, "auth.eab.protected", result="failed")
        raise AcmeError("malformed", "Invalid EAB protected header") from exc
    log_event(logger, logging.DEBUG, "auth.eab.protected", result="ok")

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

    hmac_key_bytes = b64url_decode(hmac_key_b64)
    if len(hmac_key_bytes) < MIN_EAB_HMAC_KEY_BYTES:
        log_event(logger, logging.DEBUG, "auth.eab.key_length", result="failed")
        raise AcmeError(
            "unauthorized",
            f"EAB HMAC key must be at least {MIN_EAB_HMAC_KEY_BYTES} bytes",
        )
    try:
        hmac_key = OctKey.import_key(hmac_key_bytes)
        eab_payload = verify_jws_signature(eab_envelope, hmac_key)
    except AcmeError as exc:
        log_event(logger, logging.DEBUG, "auth.eab.signature", result="failed")
        raise AcmeError("unauthorized", f"EAB verification failed: {exc.detail}") from exc
    log_event(logger, logging.DEBUG, "auth.eab.signature", result="ok")

    if not isinstance(eab_payload, dict):
        log_event(logger, logging.DEBUG, "auth.eab.payload", result="failed")
        raise AcmeError("malformed", "EAB payload must contain client JWK")
    log_event(logger, logging.DEBUG, "auth.eab.payload", result="ok")

    # We are checking that the EAB is signed with exactly the same public key with which the client is registered.
    try:
        embedded_key = import_key(eab_payload)
    except Exception as exc:
        log_event(logger, logging.DEBUG, "auth.eab.jwk", result="failed")
        raise AcmeError("malformed", "Invalid JWK inside EAB payload") from exc
    log_event(logger, logging.DEBUG, "auth.eab.jwk", result="ok")

    if embedded_key.thumbprint() != client_jwk_thumbprint:
        log_event(logger, logging.DEBUG, "auth.eab.jwk_match", result="failed")
        raise AcmeError("unauthorized", "EAB JWK does not match account JWK")
    log_event(logger, logging.DEBUG, "auth.eab.jwk_match", result="ok")
