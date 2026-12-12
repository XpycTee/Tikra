from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from tikra.api.routes import (
    serialize_authorization,
    serialize_challenge,
    serialize_order,
)
from tikra.core.config import Settings
from tikra.db.models import Authorization, Challenge, Order


def _settings() -> Settings:
    return Settings(
        base_url=urlparse("https://ra.example.test/acme"),
        debug=True,
    )


def test_serialize_challenge_omits_validation_time_until_validated() -> None:
    challenge = Challenge(id=12, type="http-01", status="pending", token="token")

    serialized = serialize_challenge(challenge, _settings())

    assert serialized == {
        "type": "http-01",
        "url": "https://ra.example.test/acme/challenge/12",
        "status": "pending",
        "token": "token",
    }


def test_serialize_challenge_formats_validation_time_as_utc() -> None:
    challenge = Challenge(
        id=12,
        type="dns-01",
        status="valid",
        token="token",
        validated_at=datetime(
            2025,
            1,
            2,
            3,
            4,
            5,
            tzinfo=timezone(timedelta(hours=3)),
        ),
    )

    serialized = serialize_challenge(challenge, _settings())

    assert serialized["validated"] == "2025-01-02T00:04:05Z"


def test_serialize_authorization_includes_wildcard_and_challenges() -> None:
    challenge = Challenge(
        id=12,
        type="dns-01",
        status="pending",
        token="token",
    )
    authorization = Authorization(
        id=7,
        identifier_type="dns",
        identifier_value="example.test",
        status="pending",
        wildcard=True,
        expires_at=datetime(2025, 1, 2, tzinfo=timezone.utc),
        challenges=[challenge],
    )

    serialized = serialize_authorization(authorization, _settings())

    assert serialized["identifier"] == {
        "type": "dns",
        "value": "example.test",
    }
    assert serialized["wildcard"] is True
    assert serialized["challenges"][0]["url"] == (
        "https://ra.example.test/acme/challenge/12"
    )


def test_serialize_order_only_exposes_certificate_when_valid() -> None:
    expires_at = datetime(2025, 1, 2, tzinfo=timezone.utc)
    authz = Authorization(id=7)
    pending = Order(
        id=4,
        status="pending",
        expires_at=expires_at,
        identifiers=[{"type": "dns", "value": "www.example.test"}],
        authorizations=[authz],
    )
    valid = Order(
        id=5,
        status="valid",
        expires_at=expires_at,
        identifiers=[{"type": "dns", "value": "www.example.test"}],
        authorizations=[authz],
        certificate_pem="-----BEGIN CERTIFICATE-----",
    )

    pending_data = serialize_order(pending, _settings())
    valid_data = serialize_order(valid, _settings())

    assert "certificate" not in pending_data
    assert valid_data["certificate"] == "https://ra.example.test/acme/cert/5"
    assert valid_data["finalize"] == "https://ra.example.test/acme/order/5/finalize"
