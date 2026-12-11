import base64
import json
import secrets
import time
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import Key, OctKey, import_key
from joserfc.registry import HeaderParameter

from tikra.core.exceptions import AcmeError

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


def verify_eab(
    eab_envelope: dict[str, Any],
    expected_kid: str,
    hmac_key_b64: str,
    expected_url: str,
    client_jwk_thumbprint: str,
) -> None:
    """Checks External Account Binding (RFC 8555 Section 7.3.4)."""
    if not isinstance(eab_envelope, dict) or "protected" not in eab_envelope:
        raise AcmeError("malformed", "Invalid externalAccountBinding format")

    try:
        eab_protected = json.loads(b64url_decode(eab_envelope["protected"]))
    except Exception as exc:
        raise AcmeError("malformed", "Invalid EAB protected header") from exc

    if eab_protected.get("alg") != "HS256":
        raise AcmeError("badSignatureAlgorithm", "EAB must use HS256")

    if eab_protected.get("kid") != expected_kid:
        raise AcmeError("unauthorized", "Unknown EAB key identifier")

    if eab_protected.get("url") != expected_url:
        raise AcmeError("unauthorized", "EAB url mismatch")

    try:
        hmac_key = OctKey.import_key(b64url_decode(hmac_key_b64))
        eab_payload = verify_jws_signature(eab_envelope, hmac_key)
    except AcmeError as exc:
        raise AcmeError("unauthorized", f"EAB verification failed: {exc.detail}") from exc

    if not isinstance(eab_payload, dict):
        raise AcmeError("malformed", "EAB payload must contain client JWK")

    # We are checking that the EAB is signed with exactly the same public key with which the client is registered.
    try:
        embedded_key = import_key(eab_payload)
    except Exception as exc:
        raise AcmeError("malformed", "Invalid JWK inside EAB payload") from exc

    if embedded_key.thumbprint() != client_jwk_thumbprint:
        raise AcmeError("unauthorized", "EAB JWK does not match account JWK")