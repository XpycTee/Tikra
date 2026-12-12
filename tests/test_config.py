from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from tikra.core.config import Settings


def test_skip_validation_requires_eab_keys() -> None:
    with pytest.raises(ValueError, match="TIKRA_EAB_KID and TIKRA_EAB_HMAC_KEY"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            skip_validation=True,
        )


def test_skip_validation_forces_eab_when_keys_are_present() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        skip_validation=True,
        eab_kid="test-kid",
        eab_hmac_key="test-key",
    )

    assert settings.eab_required is True


@pytest.mark.parametrize(
    ("resolver", "expected_message"),
    [
        ("not-an-ip", "not-an-ip"),
        ("192.0.2.999", "192.0.2.999"),
    ],
)
def test_settings_reject_invalid_dns_resolver(
    resolver: str,
    expected_message: str,
) -> None:
    with pytest.raises(ValueError, match=expected_message):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            dns_resolvers=(resolver,),
        )


def test_settings_accept_ipv4_and_ipv6_dns_resolvers() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        dns_resolvers=("192.0.2.53", "2001:db8::53"),
    )

    assert settings.dns_resolvers == ("192.0.2.53", "2001:db8::53")


def test_build_url_preserves_base_and_removes_query_and_fragment() -> None:
    base_url = urlparse("https://ra.example.test/acme/?old=1#fragment")
    settings = Settings(base_url=base_url)

    assert settings.build_url("nonce") == "https://ra.example.test/acme/nonce"
    assert settings.base_url == base_url


def test_from_environment_cleans_domain_and_resolver_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: False,
        str=lambda name, default=None: default,
        path=lambda name, default: Path("/tmp/tikra-test-data"),
        list=lambda name, default: {
            "TIKRA_ALLOWED_DOMAINS": [" *.example.test ", "", "www.example.test "],
            "TIKRA_DNS_RESOLVERS": [" 192.0.2.53 ", ""],
        }[name],
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.allowed_domains == ("*.example.test", "www.example.test")
    assert settings.dns_resolvers == ("192.0.2.53",)
    assert settings.data_dir == Path("/tmp/tikra-test-data")
