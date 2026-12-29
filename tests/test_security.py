import base64
import json

import pytest
from joserfc import jws
from joserfc.jwk import Key, OctKey, generate_key

from tikra.core.exceptions import AcmeError
from tikra.core.security import (
    ACME_JWS_REGISTRY,
    EAB_JWS_REGISTRY,
    NonceManager,
    verify_eab,
    verify_jws_signature,
    verify_key_change_inner_jws,
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _signed_jws(
    payload: bytes,
    key: Key,
    protected: dict[str, object],
) -> dict[str, str]:
    return jws.serialize_json(
        {"protected": protected},
        payload,
        key,
        registry=EAB_JWS_REGISTRY if isinstance(key, OctKey) else ACME_JWS_REGISTRY,
    )


def test_nonce_is_single_use() -> None:
    manager = NonceManager()
    nonce = manager.generate()

    assert manager.consume(nonce) is True
    assert manager.consume(nonce) is False
    assert manager.consume(None) is False
    assert manager.consume("") is False


def test_expired_nonce_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 100.0
    monkeypatch.setattr("tikra.core.security.time.monotonic", lambda: now)
    manager = NonceManager(ttl_seconds=5)
    nonce = manager.generate()

    now = 106.0

    assert manager.consume(nonce) is False


def test_expired_nonces_are_removed_when_capacity_is_reached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 100.0
    monkeypatch.setattr("tikra.core.security.time.monotonic", lambda: now)
    manager = NonceManager(ttl_seconds=5, max_size=1)
    expired_nonce = manager.generate()

    now = 106.0
    fresh_nonce = manager.generate()

    assert manager.consume(expired_nonce) is False
    assert manager.consume(fresh_nonce) is True


def test_verify_jws_signature_returns_json_payload() -> None:
    key = generate_key("EC", "P-256", private=True)
    envelope = _signed_jws(
        b'{"contact":["mailto:admin@example.test"]}',
        key,
        {"alg": "ES256", "url": "https://ra.example.test/account"},
    )

    assert verify_jws_signature(envelope, key) == {
        "contact": ["mailto:admin@example.test"]
    }


def test_verify_jws_signature_accepts_empty_post_as_get_payload() -> None:
    key = generate_key("EC", "P-256", private=True)
    envelope = _signed_jws(
        b"",
        key,
        {"alg": "ES256", "url": "https://ra.example.test/order/1"},
    )

    assert verify_jws_signature(envelope, key) is None


def test_verify_jws_signature_rejects_tampered_signature() -> None:
    key = generate_key("EC", "P-256", private=True)
    envelope = _signed_jws(
        b'{"status":"valid"}',
        key,
        {"alg": "ES256", "url": "https://ra.example.test/order/1"},
    )
    envelope["signature"] = _b64url(b"invalid-signature")

    with pytest.raises(AcmeError) as exc_info:
        verify_jws_signature(envelope, key)

    assert exc_info.value.error_type == "malformed"


def test_verify_jws_signature_rejects_non_json_payload() -> None:
    key = generate_key("EC", "P-256", private=True)
    envelope = _signed_jws(
        b"not-json",
        key,
        {"alg": "ES256", "url": "https://ra.example.test/order/1"},
    )

    with pytest.raises(AcmeError) as exc_info:
        verify_jws_signature(envelope, key)

    assert exc_info.value.error_type == "malformed"


def test_verify_eab_accepts_matching_client_jwk() -> None:
    client_key = generate_key("EC", "P-256", private=False)
    client_jwk = client_key.as_dict(private=False)
    expected_kid = "test-account-key"
    expected_url = "https://ra.example.test/account"
    hmac_key = b"test-eab-secret-that-is-long-enough"
    hmac_key_b64 = _b64url(hmac_key)
    envelope = _signed_jws(
        json.dumps(client_jwk).encode(),
        OctKey.import_key(hmac_key),
        {"alg": "HS256", "kid": expected_kid, "url": expected_url},
    )

    verify_eab(
        eab_envelope=envelope,
        expected_kid=expected_kid,
        hmac_key_b64=hmac_key_b64,
        expected_url=expected_url,
        client_jwk_thumbprint=client_key.thumbprint(),
    )


def test_verify_eab_rejects_hmac_key_shorter_than_32_bytes() -> None:
    client_key = generate_key("EC", "P-256", private=False)
    hmac_key = b"test-eab-secret-that-is-long-enough"
    envelope = _signed_jws(
        json.dumps(client_key.as_dict(private=False)).encode(),
        OctKey.import_key(hmac_key),
        {
            "alg": "HS256",
            "kid": "test-account-key",
            "url": "https://ra.example.test/account",
        },
    )

    with pytest.raises(AcmeError, match="at least 32 bytes") as exc_info:
        verify_eab(
            eab_envelope=envelope,
            expected_kid="test-account-key",
            hmac_key_b64=_b64url(b"short-eab-key"),
            expected_url="https://ra.example.test/account",
            client_jwk_thumbprint=client_key.thumbprint(),
        )

    assert exc_info.value.error_type == "unauthorized"


@pytest.mark.parametrize(
    ("header_change", "expected_error"),
    [
        ({"kid": "wrong-kid"}, "unauthorized"),
        ({"url": "https://ra.example.test/other"}, "unauthorized"),
        ({"alg": "HS384"}, "badSignatureAlgorithm"),
    ],
)
def test_verify_eab_rejects_invalid_protected_header(
    header_change: dict[str, str],
    expected_error: str,
) -> None:
    client_key = generate_key("EC", "P-256", private=False)
    hmac_key = b"test-eab-secret-that-is-long-enough"
    headers = {
        "alg": "HS256",
        "kid": "test-account-key",
        "url": "https://ra.example.test/account",
    }
    headers.update(header_change)
    envelope = _signed_jws(
        json.dumps(client_key.as_dict(private=False)).encode(),
        OctKey.import_key(hmac_key),
        {
            "alg": "HS256",
            "kid": "test-account-key",
            "url": "https://ra.example.test/account",
        },
    )
    envelope["protected"] = _b64url(json.dumps(headers).encode())

    with pytest.raises(AcmeError) as exc_info:
        verify_eab(
            eab_envelope=envelope,
            expected_kid="test-account-key",
            hmac_key_b64=_b64url(hmac_key),
            expected_url="https://ra.example.test/account",
            client_jwk_thumbprint=client_key.thumbprint(),
        )

    assert exc_info.value.error_type == expected_error


def test_verify_eab_rejects_client_jwk_thumbprint_mismatch() -> None:
    embedded_key = generate_key("EC", "P-256", private=False)
    other_key = generate_key("EC", "P-256", private=False)
    hmac_key = b"test-eab-secret-that-is-long-enough"
    envelope = _signed_jws(
        json.dumps(embedded_key.as_dict(private=False)).encode(),
        OctKey.import_key(hmac_key),
        {
            "alg": "HS256",
            "kid": "test-account-key",
            "url": "https://ra.example.test/account",
        },
    )

    with pytest.raises(AcmeError) as exc_info:
        verify_eab(
            eab_envelope=envelope,
            expected_kid="test-account-key",
            hmac_key_b64=_b64url(hmac_key),
            expected_url="https://ra.example.test/account",
            client_jwk_thumbprint=other_key.thumbprint(),
        )

    assert exc_info.value.error_type == "unauthorized"


def test_verify_eab_rejects_invalid_signature() -> None:
    client_key = generate_key("EC", "P-256", private=False)
    hmac_key = b"test-eab-secret-that-is-long-enough"
    envelope = _signed_jws(
        json.dumps(client_key.as_dict(private=False)).encode(),
        OctKey.import_key(hmac_key),
        {
            "alg": "HS256",
            "kid": "test-account-key",
            "url": "https://ra.example.test/account",
        },
    )
    envelope["signature"] = _b64url(b"tampered-eab-signature")

    with pytest.raises(AcmeError) as exc_info:
        verify_eab(
            eab_envelope=envelope,
            expected_kid="test-account-key",
            hmac_key_b64=_b64url(hmac_key),
            expected_url="https://ra.example.test/account",
            client_jwk_thumbprint=client_key.thumbprint(),
        )

    assert exc_info.value.error_type == "unauthorized"


@pytest.mark.parametrize(
    "envelope",
    [
        {},
        {"protected": _b64url(b"not-json")},
    ],
)
def test_verify_eab_rejects_missing_or_malformed_protected_header(
    envelope: dict[str, str],
) -> None:
    with pytest.raises(AcmeError) as exc_info:
        verify_eab(
            eab_envelope=envelope,
            expected_kid="test-account-key",
            hmac_key_b64=_b64url(b"test-eab-secret-that-is-long-enough"),
            expected_url="https://ra.example.test/account",
            client_jwk_thumbprint="unused",
        )

    assert exc_info.value.error_type == "malformed"


def test_verify_eab_rejects_non_object_payload() -> None:
    hmac_key = b"test-eab-secret-that-is-long-enough"
    envelope = _signed_jws(
        b"",
        OctKey.import_key(hmac_key),
        {
            "alg": "HS256",
            "kid": "test-account-key",
            "url": "https://ra.example.test/account",
        },
    )

    with pytest.raises(AcmeError) as exc_info:
        verify_eab(
            eab_envelope=envelope,
            expected_kid="test-account-key",
            hmac_key_b64=_b64url(hmac_key),
            expected_url="https://ra.example.test/account",
            client_jwk_thumbprint="unused",
        )

    assert exc_info.value.error_type == "malformed"


def test_verify_eab_rejects_invalid_embedded_jwk() -> None:
    hmac_key = b"test-eab-secret-that-is-long-enough"
    envelope = _signed_jws(
        b'{"kty":"unsupported"}',
        OctKey.import_key(hmac_key),
        {
            "alg": "HS256",
            "kid": "test-account-key",
            "url": "https://ra.example.test/account",
        },
    )

    with pytest.raises(AcmeError) as exc_info:
        verify_eab(
            eab_envelope=envelope,
            expected_kid="test-account-key",
            hmac_key_b64=_b64url(hmac_key),
            expected_url="https://ra.example.test/account",
            client_jwk_thumbprint="unused",
        )

    assert exc_info.value.error_type == "malformed"


@pytest.mark.parametrize(
    "payload", [b"null", b"[]", b'""', b"false", b"0", b'{"a":1,"a":2}', b'{"x":NaN}']
)
def test_only_json_objects_are_accepted_as_nonempty_payloads(payload: bytes) -> None:
    key = generate_key("EC", "P-256", private=True)
    envelope = _signed_jws(payload, key, {"alg": "ES256", "url": "https://ra.test"})
    with pytest.raises(AcmeError) as error:
        verify_jws_signature(envelope, key)
    assert error.value.error_type == "malformed"


def test_hs256_is_reserved_for_eab() -> None:
    key = OctKey.import_key(b"a" * 32)
    envelope = _signed_jws(b"{}", key, {"alg": "HS256", "url": "https://ra.test"})
    with pytest.raises(AcmeError) as error:
        verify_jws_signature(envelope, key)
    assert error.value.error_type == "badSignatureAlgorithm"


@pytest.mark.parametrize("field", ["oldKey", "jwk"])
@pytest.mark.parametrize("private", [True, False])
def test_key_change_requires_public_asymmetric_keys(field: str, private: bool) -> None:
    url = "https://ra.test/key-change"
    key = generate_key("EC", "P-256", private=True)
    invalid = key.as_dict(private=True) if private else {"kty": "oct", "k": "secret"}
    public = key.as_dict(private=False)
    envelope = _signed_jws(
        json.dumps({"oldKey": invalid if field == "oldKey" else public}).encode(),
        key,
        {"alg": "ES256", "url": url, "jwk": invalid if field == "jwk" else public},
    )
    with pytest.raises(AcmeError) as error:
        verify_key_change_inner_jws(envelope, expected_url=url)
    assert error.value.error_type == "badPublicKey"


@pytest.mark.parametrize(
    "change",
    [
        {"header": {}}, {"signatures": []}, {"extra": 1}, {"signature": []},
        {"payload": None}, {"protected": 42}, {"protected": _b64url(b"[]")},
        {"signature": "x=="}, {"protected": _b64url(b'{"alg":{}}')},
    ],
)
def test_eab_and_acme_require_flattened_jws(change: dict[str, object]) -> None:
    url = "https://ra.test/new-acct"
    secret = b"a" * 32
    key = OctKey.import_key(secret)
    envelope = _signed_jws(b"{}", key, {"alg": "HS256", "url": url, "kid": "test"})
    envelope.update(change)
    with pytest.raises(AcmeError) as error:
        verify_eab(envelope, "test", _b64url(secret), url, "unused")
    assert error.value.error_type == "malformed"
    with pytest.raises(AcmeError) as error:
        verify_jws_signature(envelope, key)
    assert error.value.error_type == "malformed"


@pytest.mark.parametrize("extra", [{"nonce": "n"}, {"jwk": {}}, {}])
def test_eab_rejects_forbidden_headers_and_private_keys(extra: dict[str, object]) -> None:
    url = "https://ra.test/new-acct"
    secret = b"a" * 32
    key = generate_key("EC", "P-256", private=True)
    envelope = _signed_jws(
        json.dumps(key.as_dict(private=not extra)).encode(),
        OctKey.import_key(secret),
        {"alg": "HS256", "kid": "test", "url": url, **extra},
    )
    with pytest.raises(AcmeError) as error:
        verify_eab(envelope, "test", _b64url(secret), url, key.thumbprint())
    assert error.value.error_type == "malformed"
