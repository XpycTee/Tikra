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
            debug=True,
        )


def test_skip_validation_forces_eab_when_keys_are_present() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        skip_validation=True,
        debug=True,
        eab_kid="test-kid",
        eab_hmac_key="test-key",
    )

    assert settings.eab_required is True


@pytest.mark.parametrize("validity_days", [0, -1])
def test_settings_reject_nonpositive_certificate_validity(validity_days: int) -> None:
    with pytest.raises(ValueError, match="TIKRA_CERTIFICATE_VALIDITY_DAYS"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            certificate_validity_days=validity_days,
            debug=True,
        )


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
            debug=True,
        )


def test_settings_accept_ipv4_and_ipv6_dns_resolvers() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        dns_resolvers=("192.0.2.53", "2001:db8::53"),
        debug=True,
    )

    assert settings.dns_resolvers == ("192.0.2.53", "2001:db8::53")


def test_settings_validate_trusted_proxy_addresses() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        proxy_trusted_hosts=("127.0.0.1", "192.0.2.0/24", "2001:db8::/32"),
        debug=True,
    )

    assert settings.proxy_trusted_hosts == (
        "127.0.0.1",
        "192.0.2.0/24",
        "2001:db8::/32",
    )

    with pytest.raises(ValueError, match="TIKRA_PROXY_TRUSTED_HOSTS"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            proxy_trusted_hosts=("not-an-ip",),
            debug=True,
        )


def test_build_url_preserves_base_and_removes_query_and_fragment() -> None:
    base_url = urlparse("https://ra.example.test/acme/?old=1#fragment")
    settings = Settings(base_url=base_url, debug=True)

    assert settings.build_url("nonce") == "https://ra.example.test/acme/nonce"
    assert settings.base_url == base_url


def test_from_environment_cleans_domain_and_resolver_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    env_values = {
        "TIKRA_ALLOWED_DOMAINS": [" *.example.test ", "", "www.example.test "],
        "TIKRA_DNS_RESOLVERS": [" 192.0.2.53 ", ""],
        "TIKRA_PROXY_TRUSTED_HOSTS": [" 192.0.2.10 ", "192.0.2.0/24"],
        "TIKRA_CERTIFICATE_VALIDITY_DAYS": 30,
        "TIKRA_LOG_LEVEL": "debug",
        "TIKRA_LOG_LEVELS": "tikra.auth=INFO, tikra.validation=DEBUG",
    }
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: name == "TIKRA_DEBUG",
        str=lambda name, default=None: env_values.get(name, default),
        path=lambda name, default: Path("/tmp/tikra-test-data")
        if name == "TIKRA_DATA_DIR"
        else default,
        list=lambda name, default: env_values.get(name, default),
        int=lambda name, default: env_values.get(name, default),
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.allowed_domains == ("*.example.test", "www.example.test")
    assert settings.dns_resolvers == ("192.0.2.53",)
    assert settings.proxy_trusted_hosts == ("192.0.2.10", "192.0.2.0/24")
    assert settings.data_dir == Path("/tmp/tikra-test-data")
    assert settings.certificate_validity_days == 30
    assert settings.log_level == "DEBUG"
    assert settings.log_levels == (
        ("tikra.auth", "INFO"),
        ("tikra.validation", "DEBUG"),
    )


def test_routeros_provider_requires_complete_https_configuration() -> None:
    with pytest.raises(ValueError, match="TIKRA_MIKROTIK_URL"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            ca_provider="routeros",
        )

    with pytest.raises(ValueError, match="HTTPS RouterOS host URL"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            ca_provider="routeros",
            mikrotik_url="http://router.example.test",
            mikrotik_user="tikra",
            mikrotik_password="test-password",
            mikrotik_signing_ca_name="MyRootCA",
        )


def test_routeros_provider_requires_signing_ca_name() -> None:
    with pytest.raises(ValueError, match="TIKRA_MIKROTIK_SIGNING_CA_NAME"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            ca_provider="routeros",
            mikrotik_url="https://router.example.test",
            mikrotik_user="tikra",
            mikrotik_password="test-password",
        )


def test_routeros_rest_url_normalizes_optional_rest_path() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        ca_provider="routeros",
        mikrotik_url="https://router.example.test/rest/",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )

    assert settings.mikrotik_rest_url == "https://router.example.test/rest"


def test_from_environment_reads_routeros_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_values = {
        "TIKRA_CA_PROVIDER": "routeros",
        "TIKRA_MIKROTIK_URL": "https://router.example.test",
        "TIKRA_MIKROTIK_USER": "tikra",
        "TIKRA_MIKROTIK_PASSWORD": "test-password",
        "TIKRA_MIKROTIK_SIGNING_CA_NAME": "MyRootCA",
        "TIKRA_MIKROTIK_TLS_CA_FILE": "",
        "TIKRA_MIKROTIK_TLS_VERIFY": "false",
    }
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: (
            env_values[name].lower() in {"true", "1", "yes"}
            if name in env_values
            else default
        ),
        str=lambda name, default=None: env_values.get(name, default),
        path=lambda name, default: default,
        list=lambda name, default: default,
        int=lambda name, default: env_values.get(name, default),
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.ca_provider == "routeros"
    assert settings.mikrotik_rest_url == "https://router.example.test/rest"
    assert settings.mikrotik_signing_ca_name == "MyRootCA"
    assert settings.mikrotik_tls_ca_file is None
    assert settings.mikrotik_tls_verify is False


def test_from_environment_defaults_to_routeros_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_values = {
        "TIKRA_MIKROTIK_URL": "https://router.example.test",
        "TIKRA_MIKROTIK_USER": "tikra",
        "TIKRA_MIKROTIK_PASSWORD": "test-password",
        "TIKRA_MIKROTIK_SIGNING_CA_NAME": "MyRootCA",
    }
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: default,
        str=lambda name, default=None: env_values.get(name, default),
        path=lambda name, default: default,
        list=lambda name, default: default,
        int=lambda name, default: env_values.get(name, default),
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.ca_provider == "routeros"


def test_debug_mode_selects_dummy_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: name == "TIKRA_DEBUG",
        str=lambda name, default=None: (
            "routeros" if name == "TIKRA_CA_PROVIDER" else default
        ),
        path=lambda name, default: default,
        list=lambda name, default: default,
        int=lambda name, default: default,
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.debug is True
    assert settings.ca_provider == "dummy"


def test_dummy_provider_requires_debug_mode() -> None:
    with pytest.raises(ValueError, match="TIKRA_DEBUG=true"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            ca_provider="dummy",
        )
