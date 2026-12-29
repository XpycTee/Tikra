import base64
import os
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from tikra.core.config import Settings
from tikra.core.eab import (
    EabProfile,
    EabProfileStore,
    decode_eab_hmac_key,
    load_eab_profiles,
)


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
        eab_hmac_key="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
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


def test_routeros_provider_requires_complete_configuration() -> None:
    with pytest.raises(ValueError, match="TIKRA_MIKROTIK_URL"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            ca_provider="routeros",
        )

    with pytest.raises(ValueError, match="HTTP or HTTPS RouterOS host URL"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            ca_provider="routeros",
            mikrotik_url="ftp://router.example.test",
            mikrotik_user="tikra",
            mikrotik_password="test-password",
            mikrotik_signing_ca_name="MyRootCA",
        )


def test_routeros_provider_accepts_http_url() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        ca_provider="routeros",
        mikrotik_url="http://router.example.test/rest/",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )

    assert settings.mikrotik_rest_url == "http://router.example.test/rest"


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
    assert settings.docs_enabled is False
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


def test_docs_require_explicit_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_config_env(monkeypatch, {})
    assert Settings.from_environment().docs_enabled is False
    _install_config_env(monkeypatch, {"TIKRA_DOCS_ENABLED": True})
    assert Settings.from_environment().docs_enabled is True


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


@pytest.mark.parametrize(
    ("raw_hosts", "expected"),
    [
        (None, ("0.0.0.0", "::")),
        ("", ("0.0.0.0", "::")),
        ("   ", ("0.0.0.0", "::")),
        ("0.0.0.0", ("0.0.0.0",)),
        ("::", ("::",)),
        ("[::]", ("::",)),
        ("172.16.43.2,fd00:16:43::2", ("172.16.43.2", "fd00:16:43::2")),
        (
            " 127.0.0.1 , 172.16.43.2 , [fd00:16:43::2] ",
            ("127.0.0.1", "172.16.43.2", "fd00:16:43::2"),
        ),
        ("[fd00:16:43::2],fd00:16:43:0::2", ("fd00:16:43::2",)),
    ],
)
def test_from_environment_parses_listen_hosts(
    monkeypatch: pytest.MonkeyPatch,
    raw_hosts: str | None,
    expected: tuple[str, ...],
) -> None:
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: name == "TIKRA_DEBUG",
        str=lambda name, default=None: (
            raw_hosts if name == "TIKRA_LISTEN_HOST" else default
        ),
        path=lambda name, default: default,
        list=lambda name, default: default,
        int=lambda name, default: default,
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.listen_hosts == expected
    assert settings.listen_port == 8000


@pytest.mark.parametrize(
    "raw_hosts",
    [
        "localhost",
        "192.0.2.999",
        "[::1",
        "::1]",
        "[127.0.0.1]",
        "127.0.0.1,,::1",
        "fe80::1%eth0",
    ],
)
def test_settings_reject_invalid_listen_hosts(raw_hosts: str) -> None:
    with pytest.raises(ValueError, match="TIKRA_LISTEN_HOST"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            listen_hosts=(raw_hosts,),
            debug=True,
        )


def test_settings_normalize_direct_listen_hosts_and_reject_empty() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        listen_hosts=("[fd00:16:43::2]", "127.0.0.1", "fd00:16:43:0::2"),
        debug=True,
    )

    assert settings.listen_hosts == ("fd00:16:43::2", "127.0.0.1")

    with pytest.raises(ValueError, match="TIKRA_LISTEN_HOST"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            listen_hosts=(),
            debug=True,
        )


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_settings_reject_invalid_listen_port(port: int) -> None:
    with pytest.raises(ValueError, match="TIKRA_LISTEN_PORT"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            listen_port=port,
            debug=True,
        )


def test_from_environment_rejects_empty_listen_host_item(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: name == "TIKRA_DEBUG",
        str=lambda name, default=None: (
            "127.0.0.1,,::1" if name == "TIKRA_LISTEN_HOST" else default
        ),
        path=lambda name, default: default,
        list=lambda name, default: default,
        int=lambda name, default: default,
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    with pytest.raises(ValueError, match="TIKRA_LISTEN_HOST"):
        Settings.from_environment()


def test_from_environment_reads_listen_port(monkeypatch: pytest.MonkeyPatch) -> None:
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: name == "TIKRA_DEBUG",
        str=lambda name, default=None: default,
        path=lambda name, default: default,
        list=lambda name, default: default,
        int=lambda name, default: 9001 if name == "TIKRA_LISTEN_PORT" else default,
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.listen_port == 9001


def test_https_defaults_are_disabled() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        debug=True,
    )

    assert settings.https_enabled is False
    assert settings.https_port == 8443
    assert settings.https_cert_mode is None
    assert settings.https_cert_file is None
    assert settings.https_key_file is None


def test_from_environment_reads_https_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    cert_file.write_text("certificate")
    key_file.write_text("key")
    env_values = {
        "TIKRA_HTTPS_ENABLED": "true",
        "TIKRA_HTTPS_PORT": 9443,
        "TIKRA_HTTPS_CERT_MODE": " MANUAL ",
        "TIKRA_HTTPS_CERT_FILE": str(cert_file),
        "TIKRA_HTTPS_KEY_FILE": str(key_file),
    }
    stub_env = SimpleNamespace(
        url=lambda name: urlparse("https://ra.example.test"),
        bool=lambda name, default: (
            env_values[name].lower() == "true"
            if name in env_values
            else (name == "TIKRA_DEBUG" if default is False else default)
        ),
        str=lambda name, default=None: env_values.get(name, default),
        path=lambda name, default: default,
        list=lambda name, default: default,
        int=lambda name, default: env_values.get(name, default),
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)

    settings = Settings.from_environment()

    assert settings.https_enabled is True
    assert settings.https_port == 9443
    assert settings.https_cert_mode == "manual"
    assert settings.https_cert_file == cert_file
    assert settings.https_key_file == key_file


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_settings_reject_invalid_https_port(port: int) -> None:
    with pytest.raises(ValueError, match="TIKRA_HTTPS_PORT"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            https_port=port,
            debug=True,
        )


def test_https_enabled_requires_cert_mode() -> None:
    with pytest.raises(ValueError, match="TIKRA_HTTPS_CERT_MODE is required"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            https_enabled=True,
            debug=True,
        )


def test_https_rejects_unknown_cert_mode() -> None:
    with pytest.raises(ValueError, match="TIKRA_HTTPS_CERT_MODE"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            https_cert_mode="file",
            debug=True,
        )


def test_https_enabled_rejects_plain_base_url() -> None:
    with pytest.raises(ValueError, match="TIKRA_BASE_URL must use https"):
        Settings(
            base_url=urlparse("http://ra.example.test"),
            https_enabled=True,
            https_cert_mode="auto",
            ca_provider="routeros",
            mikrotik_url="https://router.example.test",
            mikrotik_user="tikra",
            mikrotik_password="test-password",
            mikrotik_signing_ca_name="MyRootCA",
        )


def test_https_port_must_differ_from_http_port() -> None:
    with pytest.raises(ValueError, match="must differ from TIKRA_LISTEN_PORT"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            listen_port=8443,
            https_enabled=True,
            https_port=8443,
            https_cert_mode="auto",
            ca_provider="routeros",
            mikrotik_url="https://router.example.test",
            mikrotik_user="tikra",
            mikrotik_password="test-password",
            mikrotik_signing_ca_name="MyRootCA",
        )


def test_https_file_mode_requires_existing_certificate_and_key(
    tmp_path: Path,
) -> None:
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    with pytest.raises(ValueError, match="TIKRA_HTTPS_CERT_FILE"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            https_enabled=True,
            https_cert_mode="manual",
            https_cert_file=cert_file,
            https_key_file=key_file,
            debug=True,
        )
    cert_file.write_text("certificate")
    with pytest.raises(ValueError, match="TIKRA_HTTPS_KEY_FILE"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            https_enabled=True,
            https_cert_mode="manual",
            https_cert_file=cert_file,
            https_key_file=key_file,
            debug=True,
        )
    key_file.write_text("key")
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        https_enabled=True,
        https_cert_mode="manual",
        https_cert_file=cert_file,
        https_key_file=key_file,
        debug=True,
    )
    assert settings.https_cert_file == cert_file
    assert settings.https_key_file == key_file


def test_disabled_https_does_not_require_files_or_mode(tmp_path: Path) -> None:
    settings = Settings(
        base_url=urlparse("http://ra.example.test"),
        https_cert_mode="manual",
        https_cert_file=tmp_path / "missing.crt",
        https_key_file=tmp_path / "missing.key",
        debug=True,
    )

    assert settings.https_enabled is False


def test_https_routeros_mode_requires_routeros_provider() -> None:
    with pytest.raises(ValueError, match="RouterOS CA provider"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            https_enabled=True,
            https_cert_mode="auto",
            debug=True,
        )


def test_https_routeros_mode_rejects_ip_hostname() -> None:
    with pytest.raises(ValueError, match="DNS hostname"):
        Settings(
            base_url=urlparse("https://192.0.2.10:8443"),
            https_enabled=True,
            https_cert_mode="auto",
            ca_provider="routeros",
            mikrotik_url="https://router.example.test",
            mikrotik_user="tikra",
            mikrotik_password="test-password",
            mikrotik_signing_ca_name="MyRootCA",
        )


def test_https_routeros_mode_accepts_routeros_provider() -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test:8443"),
        https_enabled=True,
        https_cert_mode="auto",
        ca_provider="routeros",
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
    )

    assert settings.https_cert_mode == "auto"


def _install_config_env(
    monkeypatch: pytest.MonkeyPatch,
    values: dict[str, object],
    *,
    config_path: Path | None = None,
) -> None:
    import tikra.core.config as config_module

    if config_path is not None:
        monkeypatch.setattr(config_module, "DEFAULT_EAB_CONFIG_PATH", config_path)
    stub_env = SimpleNamespace(
        url=lambda name: urlparse(
            str(values.get(name, "https://ra.example.test"))
        ),
        bool=lambda name, default: values.get(
            name,
            True if name == "TIKRA_DEBUG" else default,
        ),
        str=lambda name, default=None: values.get(name, default),
        path=lambda name, default: values.get(name, default),
        list=lambda name, default: values.get(name, default),
        int=lambda name, default: values.get(name, default),
    )
    monkeypatch.setattr("tikra.core.config.env", stub_env)


def _write_eab_yaml(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_load_eab_profiles_accepts_valid_profiles(tmp_path: Path) -> None:
    key_one = "dGhpcyBpcyBhIHNlY3JldCBrZXkgZm9yIG1pa3JvdGlr"
    key_two = "YW5vdGhlciBzZWNyZXQga2V5IGZvciBwcmludGVycyE"
    path = _write_eab_yaml(
        tmp_path / "eab.yml",
        f"""
profiles:
  - kid: "mikrotik-routers"
    hmac_key: "{key_one}"
    days_valid: 90
    allowed_domains:
      - "*.Router.Local"
      - "nas.local"
  - kid: "simple"
    hmac_key: "{key_two}"
    allowed_domains: []
  - kid: "inherit"
    hmac_key: "{key_two}"
""",
    )

    profiles = load_eab_profiles(path)

    assert [profile.kid for profile in profiles] == [
        "mikrotik-routers",
        "simple",
        "inherit",
    ]
    assert profiles[0].days_valid == 90
    assert profiles[0].allowed_domains == ("*.router.local", "nas.local")
    assert profiles[1].allowed_domains == ()
    assert profiles[1].effective_allowed_domains is None
    assert profiles[2].days_valid is None
    assert profiles[2].allowed_domains is None
    assert profiles[2].effective_allowed_domains is None
    assert key_one not in repr(profiles[0])


@pytest.mark.parametrize(
    ("content", "expected_error"),
    [
        ("profiles: []\n", "non-empty list"),
        ("profiles: not-a-list\n", "non-empty list"),
        ("- kid: x\n", "mapping containing 'profiles'"),
        ("profiles:\n  - kid: x\n", "requires a string 'hmac_key'"),
        ("unknown: true\nprofiles:\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n", "Unknown EAB config key"),
        (
            "profiles:\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n    extra: 1\n",
            "Unknown key",
        ),
        (
            "profiles:\n  - kid: x\n    kid: y\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n",
            "duplicate key",
        ),
        (
            "profiles:\n  - kid: ''\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n",
            "non-empty 'kid'",
        ),
        (
            "profiles:\n  - kid: x\n    hmac_key: 'not valid!'\n",
            "base64url",
        ),
        (
            "profiles:\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n    days_valid: 0\n",
            "positive integer",
        ),
        (
            "profiles:\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n    allowed_domains: nope\n",
            "must be a list",
        ),
        (
            "profiles:\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n    allowed_domains: [1]\n",
            "must be strings",
        ),
        (
            "profiles:\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n    allowed_domains: ['a.*.local']\n",
            "leading '\\*\\.' wildcard",
        ),
        (
            "profiles:\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n  - kid: x\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n",
            "Duplicate EAB profile kid",
        ),
        ("profiles: [\n", "Invalid EAB YAML config"),
    ],
)
def test_load_eab_profiles_rejects_invalid_config(
    tmp_path: Path,
    content: str,
    expected_error: str,
) -> None:
    path = _write_eab_yaml(tmp_path / "eab.yml", content)

    with pytest.raises(ValueError, match=expected_error):
        load_eab_profiles(path)


def test_eab_hmac_key_requires_at_least_32_bytes(tmp_path: Path) -> None:
    key_31 = base64.urlsafe_b64encode(b"x" * 31).rstrip(b"=").decode("ascii")
    key_32 = base64.urlsafe_b64encode(b"x" * 32).rstrip(b"=").decode("ascii")

    with pytest.raises(ValueError, match="at least 32 bytes"):
        decode_eab_hmac_key(key_31)
    assert len(decode_eab_hmac_key(key_32)) == 32
    assert EabProfile(kid="valid", hmac_key=key_32).kid == "valid"

    with pytest.raises(ValueError, match="at least 32 bytes"):
        EabProfile(kid="short", hmac_key=key_31)

    with pytest.raises(ValueError, match="at least 32 bytes"):
        Settings(
            base_url=urlparse("https://ra.example.test"),
            eab_required=True,
            eab_kid="short",
            eab_hmac_key=key_31,
            debug=True,
        )

    config_path = _write_eab_yaml(
        tmp_path / "short.yml",
        f"""
profiles:
  - kid: "short"
    hmac_key: "{key_31}"
""",
    )
    with pytest.raises(ValueError, match="at least 32 bytes"):
        load_eab_profiles(config_path)


def test_settings_rejects_invalid_allowed_domain_patterns() -> None:
    for pattern in ("a.*.example.test", "www.example.test?x", "example.test."):
        with pytest.raises(ValueError, match="domain allowlist|Invalid domain"):
            Settings(
                base_url=urlparse("https://ra.example.test"),
                allowed_domains=(pattern,),
                debug=True,
            )


def test_from_environment_simple_eab_synthesizes_profile(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": True,
            "TIKRA_EAB_KID": "simple-kid",
            "TIKRA_EAB_HMAC_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
            "TIKRA_CERTIFICATE_VALIDITY_DAYS": 45,
            "TIKRA_ALLOWED_DOMAINS": ["*.example.test"],
        },
        config_path=tmp_path / "missing.yml",
    )

    settings = Settings.from_environment()

    assert settings.eab_required is True
    assert settings.eab_config_path is None
    assert len(settings.eab_profiles) == 1
    profile = settings.eab_profiles[0]
    assert profile.kid == "simple-kid"
    assert profile.days_valid == 45
    assert profile.allowed_domains == ("*.example.test",)


def test_from_environment_yaml_file_takes_priority_over_env_keys(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = _write_eab_yaml(
        tmp_path / "eab.yml",
        "profiles:\n  - kid: yaml-kid\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n",
    )
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": True,
            "TIKRA_EAB_KID": "env-kid",
            "TIKRA_EAB_HMAC_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
            "TIKRA_EAB_CONFIG_PATH": str(path),
        },
    )

    settings = Settings.from_environment()

    assert settings.eab_config_path == path
    assert settings.eab_kid is None
    assert settings.eab_hmac_key is None
    assert [profile.kid for profile in settings.eab_profiles] == ["yaml-kid"]


def test_from_environment_default_yaml_path_takes_priority(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    default_path = _write_eab_yaml(
        tmp_path / "default-eab.yml",
        "profiles:\n  - kid: default-kid\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n",
    )
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": True,
            "TIKRA_EAB_KID": "env-kid",
            "TIKRA_EAB_HMAC_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
        },
        config_path=default_path,
    )

    settings = Settings.from_environment()

    assert settings.eab_config_path == default_path
    assert [profile.kid for profile in settings.eab_profiles] == ["default-kid"]


def test_from_environment_explicit_missing_yaml_path_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": True,
            "TIKRA_EAB_CONFIG_PATH": str(tmp_path / "missing.yml"),
            "TIKRA_EAB_KID": "env-kid",
            "TIKRA_EAB_HMAC_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
        },
    )

    with pytest.raises(ValueError, match="TIKRA_EAB_CONFIG_PATH"):
        Settings.from_environment()


def test_from_environment_partial_env_keys_without_yaml_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": True,
            "TIKRA_EAB_KID": "env-kid",
        },
        config_path=tmp_path / "missing.yml",
    )

    with pytest.raises(ValueError, match="TIKRA_EAB_KID and TIKRA_EAB_HMAC_KEY"):
        Settings.from_environment()


def test_from_environment_partial_env_keys_are_ignored_when_yaml_exists(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = _write_eab_yaml(
        tmp_path / "eab.yml",
        "profiles:\n  - kid: yaml-kid\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n",
    )
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": True,
            "TIKRA_EAB_CONFIG_PATH": str(path),
            "TIKRA_EAB_KID": "env-kid",
        },
    )

    settings = Settings.from_environment()

    assert settings.eab_kid is None
    assert settings.eab_hmac_key is None
    assert [profile.kid for profile in settings.eab_profiles] == ["yaml-kid"]


def test_from_environment_skip_validation_uses_yaml_profile(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = _write_eab_yaml(
        tmp_path / "eab.yml",
        "profiles:\n  - kid: yaml-kid\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n",
    )
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": False,
            "TIKRA_SKIP_VALIDATION": True,
            "TIKRA_EAB_CONFIG_PATH": str(path),
        },
    )

    settings = Settings.from_environment()

    assert settings.eab_required is True
    assert settings.eab_config_path == path
    assert [profile.kid for profile in settings.eab_profiles] == ["yaml-kid"]


def test_from_environment_disabled_eab_ignores_env_keys(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_config_env(
        monkeypatch,
        {
            "TIKRA_EAB_ENABLED": False,
            "TIKRA_EAB_KID": "env-kid",
            "TIKRA_EAB_HMAC_KEY": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
        },
        config_path=tmp_path / "missing.yml",
    )

    settings = Settings.from_environment()

    assert settings.eab_required is False
    assert settings.eab_kid is None
    assert settings.eab_hmac_key is None
    assert settings.eab_profiles == ()


def test_invalid_eab_yaml_omits_source_lines(tmp_path: Path) -> None:
    path = _write_eab_yaml(tmp_path / "eab.yml", "profiles: [private-marker: ] ]\n")
    with pytest.raises(ValueError, match="Invalid EAB YAML config") as error:
        load_eab_profiles(path)
    assert "private-marker" not in str(error.value)


def test_eab_profile_store_detects_atomic_replacement(tmp_path: Path) -> None:
    key = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    content = f"profiles:\n  - kid: first\n    hmac_key: {key}\n"
    path = _write_eab_yaml(tmp_path / "eab.yml", content)
    store = EabProfileStore(path, load_eab_profiles(path))
    replacement = _write_eab_yaml(tmp_path / "next.yml", content.replace("first", "other"))
    stamp = path.stat().st_mtime_ns
    os.utime(replacement, ns=(stamp, stamp))
    replacement.replace(path)
    assert store.get_profiles()[0].kid == "other"


def test_eab_profile_store_hot_reload_and_failures(tmp_path: Path) -> None:
    path = _write_eab_yaml(
        tmp_path / "eab.yml",
        "profiles:\n  - kid: first\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n    days_valid: 10\n",
    )
    store = EabProfileStore(path, load_eab_profiles(path))
    assert [profile.kid for profile in store.get_profiles()] == ["first"]

    _write_eab_yaml(
        path,
        "profiles:\n  - kid: second\n    hmac_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n    days_valid: 20\n",
    )
    assert [profile.kid for profile in store.get_profiles()] == ["second"]

    _write_eab_yaml(path, "profiles: []\n")
    assert [profile.kid for profile in store.get_profiles()] == ["second"]

    path.unlink()
    assert store.get_profiles() == ()


def test_eab_profile_store_keeps_missing_path_static_profiles(
    tmp_path: Path,
) -> None:
    profile = EabProfile(kid="static", hmac_key="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY")
    store = EabProfileStore(None, (profile,))
    assert store.get_profiles() == (profile,)
