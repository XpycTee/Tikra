from dataclasses import dataclass, field
import ipaddress
import logging
from pathlib import Path
from urllib.parse import ParseResult, urlparse, urlunparse

from environs import Env

from tikra.core.domains import normalize_domain_patterns
from tikra.core.eab import EabProfile, load_eab_profiles
from tikra.core.logging import normalize_log_level, normalize_log_levels

env = Env()
env.read_env()
logger = logging.getLogger("tikra.app")

DEFAULT_EAB_CONFIG_PATH = Path("/config/eab.yml")


def _parse_clean_list(raw_items: list[str]) -> tuple[str, ...]:
    return tuple(item.strip() for item in raw_items if item.strip())


def _parse_optional_path(raw_path: str | None) -> Path | None:
    if raw_path is None or not raw_path.strip():
        return None
    return Path(raw_path)


DEFAULT_LISTEN_HOSTS = ("0.0.0.0", "::")
DEFAULT_LISTEN_PORT = 8000
DEFAULT_HTTPS_PORT = 8443
HTTPS_CERT_MODES = {"manual", "auto"}


def _normalize_listen_host(raw_host: str) -> str:
    host = raw_host.strip()
    if not host:
        raise ValueError("TIKRA_LISTEN_HOST must not contain empty addresses.")

    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")) or ":" not in host:
            raise ValueError(
                f"Invalid bracketed IPv6 address in TIKRA_LISTEN_HOST: '{host}'"
            )
        host = host[1:-1]

    if "%" in host:
        raise ValueError(
            "Scoped IPv6 addresses are not supported in TIKRA_LISTEN_HOST: "
            f"'{raw_host.strip()}'"
        )

    try:
        return str(ipaddress.ip_address(host))
    except ValueError as exc:
        raise ValueError(
            f"Invalid IP address in TIKRA_LISTEN_HOST: '{raw_host.strip()}'"
        ) from exc


def _parse_listen_hosts(raw_hosts: str | None) -> tuple[str, ...]:
    if raw_hosts is None or not raw_hosts.strip():
        return DEFAULT_LISTEN_HOSTS

    hosts: list[str] = []
    for raw_host in raw_hosts.split(","):
        host = _normalize_listen_host(raw_host)
        if host not in hosts:
            hosts.append(host)
    return tuple(hosts)


def http_listener_from_environment() -> tuple[tuple[str, ...], int]:
    hosts = _parse_listen_hosts(env.str("TIKRA_LISTEN_HOST", None))
    return hosts, env.int("TIKRA_LISTEN_PORT", DEFAULT_LISTEN_PORT)


def _normalize_listen_hosts(hosts: tuple[str, ...]) -> tuple[str, ...]:
    if not hosts:
        raise ValueError("TIKRA_LISTEN_HOST must contain at least one address.")

    normalized: list[str] = []
    for raw_host in hosts:
        host = _normalize_listen_host(raw_host)
        if host not in normalized:
            normalized.append(host)
    return tuple(normalized)


@dataclass(frozen=True)
class Settings:
    base_url: ParseResult
    skip_validation: bool = False
    certificate_validity_days: int = 90
    eab_required: bool = False
    eab_kid: str | None = None
    eab_hmac_key: str | None = field(default=None, repr=False)
    eab_profiles: tuple[EabProfile, ...] = ()
    eab_config_path: Path | None = None
    data_dir: Path = Path("/data")
    allowed_domains: tuple[str, ...] = ()
    dns_resolvers: tuple[str, ...] = ()
    proxy_trusted_hosts: tuple[str, ...] = ("127.0.0.1", "::1")
    rate_limit_window_seconds: int = 60
    rate_limit_ip_global: int = 120
    rate_limit_account_global: int = 120
    rate_limit_ip_mutating: int = 10
    rate_limit_account_mutating: int = 10
    rate_limit_ip_sensitive: int = 30
    rate_limit_account_sensitive: int = 30
    listen_hosts: tuple[str, ...] = DEFAULT_LISTEN_HOSTS
    listen_port: int = DEFAULT_LISTEN_PORT
    https_enabled: bool = False
    https_port: int = DEFAULT_HTTPS_PORT
    https_cert_mode: str | None = None
    https_cert_file: Path | None = None
    https_key_file: Path | None = None
    debug: bool = False
    ca_provider: str | None = None
    mikrotik_url: str | None = None
    mikrotik_user: str | None = None
    mikrotik_password: str | None = field(default=None, repr=False)
    mikrotik_signing_ca_name: str | None = None
    mikrotik_tls_ca_file: Path | None = None
    mikrotik_tls_verify: bool = True
    log_level: str = "INFO"
    log_levels: tuple[tuple[str, str], ...] = ()
    docs_enabled: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "log_level", normalize_log_level(self.log_level))
        object.__setattr__(self, "log_levels", normalize_log_levels(self.log_levels))
        object.__setattr__(
            self, "listen_hosts", _normalize_listen_hosts(self.listen_hosts)
        )

        if self.certificate_validity_days < 1:
            raise ValueError("TIKRA_CERTIFICATE_VALIDITY_DAYS must be a positive integer.")

        if not 1 <= self.listen_port <= 65535:
            raise ValueError("TIKRA_LISTEN_PORT must be between 1 and 65535.")

        if not 1 <= self.https_port <= 65535:
            raise ValueError("TIKRA_HTTPS_PORT must be between 1 and 65535.")

        for name in (
            "rate_limit_window_seconds",
            "rate_limit_ip_global",
            "rate_limit_account_global",
            "rate_limit_ip_mutating",
            "rate_limit_account_mutating",
            "rate_limit_ip_sensitive",
            "rate_limit_account_sensitive",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"TIKRA_{name.upper()} must be a positive integer.")

        if self.https_cert_mode is not None:
            normalized_https_cert_mode = self.https_cert_mode.strip().lower()
            object.__setattr__(
                self,
                "https_cert_mode",
                normalized_https_cert_mode or None,
            )

        if self.https_cert_mode is not None and self.https_cert_mode not in HTTPS_CERT_MODES:
            raise ValueError("TIKRA_HTTPS_CERT_MODE must be 'manual' or 'auto'.")

        if self.https_enabled:
            if self.https_port == self.listen_port:
                raise ValueError(
                    "TIKRA_HTTPS_PORT must differ from TIKRA_LISTEN_PORT when HTTPS is enabled."
                )

            if self.base_url.scheme != "https":
                raise ValueError(
                    "TIKRA_BASE_URL must use https when TIKRA_HTTPS_ENABLED=true."
                )

            if self.https_cert_mode is None:
                raise ValueError(
                    "TIKRA_HTTPS_CERT_MODE is required when TIKRA_HTTPS_ENABLED=true."
                )

            if self.https_cert_mode == "manual":
                if self.https_cert_file is None or self.https_key_file is None:
                    raise ValueError(
                        "TIKRA_HTTPS_CERT_FILE and TIKRA_HTTPS_KEY_FILE are required "
                        "when TIKRA_HTTPS_CERT_MODE=manual."
                    )
                if not self.https_cert_file.is_file():
                    raise ValueError(
                        "TIKRA_HTTPS_CERT_FILE must point to an existing certificate file."
                    )
                if not self.https_key_file.is_file():
                    raise ValueError(
                        "TIKRA_HTTPS_KEY_FILE must point to an existing private key file."
                    )
            else:
                effective_ca_provider = self.ca_provider or (
                    "dummy" if self.debug else "routeros"
                )
                if effective_ca_provider != "routeros":
                    raise ValueError(
                        "TIKRA_HTTPS_CERT_MODE=auto requires the RouterOS CA provider."
                    )
                hostname = self.base_url.hostname
                if not hostname:
                    raise ValueError(
                        "TIKRA_BASE_URL must contain a hostname when "
                        "TIKRA_HTTPS_CERT_MODE=auto."
                    )
                try:
                    ipaddress.ip_address(hostname)
                except ValueError:
                    pass
                else:
                    raise ValueError(
                        "TIKRA_BASE_URL must use a DNS hostname, not an IP address, "
                        "when TIKRA_HTTPS_CERT_MODE=auto."
                    )

        # In whitelist mode, EAB is forcibly enabled even if TIKRA_EAB_ENABLED is not set
        if self.skip_validation and not self.eab_required:
            object.__setattr__(self, "eab_required", True)

        object.__setattr__(
            self,
            "allowed_domains",
            normalize_domain_patterns(self.allowed_domains),
        )

        profiles = tuple(self.eab_profiles)
        if self.eab_required and not profiles and self.eab_kid and self.eab_hmac_key:
            profiles = (
                EabProfile(
                    kid=self.eab_kid,
                    hmac_key=self.eab_hmac_key,
                    days_valid=self.certificate_validity_days,
                    allowed_domains=self.allowed_domains,
                ),
            )
        seen_kids: set[str] = set()
        for profile in profiles:
            if profile.kid in seen_kids:
                raise ValueError(f"Duplicate EAB profile kid '{profile.kid}'.")
            seen_kids.add(profile.kid)
        object.__setattr__(self, "eab_profiles", profiles)

        # Verify that EAB profiles are actually available when EAB is active
        if self.eab_required and not profiles:
            raise ValueError(
                "TIKRA_EAB_KID and TIKRA_EAB_HMAC_KEY must be set when EAB or skip_validation is enabled."
            )

        if self.ca_provider is None:
            object.__setattr__(
                self,
                "ca_provider",
                "dummy" if self.debug else "routeros",
            )

        for resolver_ip in self.dns_resolvers:
            try:
                ipaddress.ip_address(resolver_ip)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid IP address in TIKRA_DNS_RESOLVERS: '{resolver_ip}'"
                ) from exc

        for proxy_host in self.proxy_trusted_hosts:
            try:
                ipaddress.ip_network(proxy_host, strict=False)
            except ValueError as exc:
                raise ValueError(
                    "Invalid IP address or network in "
                    f"TIKRA_PROXY_TRUSTED_HOSTS: '{proxy_host}'"
                ) from exc

        if self.ca_provider not in {"dummy", "routeros"}:
            raise ValueError("TIKRA_CA_PROVIDER must be 'dummy' or 'routeros'.")

        if self.ca_provider == "dummy" and not self.debug:
            raise ValueError("DummyCAProvider is only available when TIKRA_DEBUG=true.")

        if self.ca_provider == "routeros":
            missing = [
                name
                for name, value in (
                    ("TIKRA_MIKROTIK_URL", self.mikrotik_url),
                    ("TIKRA_MIKROTIK_USER", self.mikrotik_user),
                    ("TIKRA_MIKROTIK_PASSWORD", self.mikrotik_password),
                    (
                        "TIKRA_MIKROTIK_SIGNING_CA_NAME",
                        self.mikrotik_signing_ca_name,
                    ),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "RouterOS CA provider requires " + ", ".join(missing) + "."
                )

            parsed_url = urlparse(self.mikrotik_url or "")
            try:
                parsed_url.port
            except ValueError:
                valid_port = False
            else:
                valid_port = True
            if not (
                parsed_url.scheme in {"http", "https"}
                and parsed_url.hostname
                and valid_port
                and parsed_url.username is None
                and parsed_url.password is None
                and not parsed_url.query
                and not parsed_url.fragment
                and parsed_url.path in {"", "/", "/rest", "/rest/"}
            ):
                raise ValueError(
                    "TIKRA_MIKROTIK_URL must be an HTTP or HTTPS RouterOS host URL "
                    "with an optional /rest path and no credentials, query, or fragment."
                )

            if (
                self.mikrotik_tls_ca_file is not None
                and not self.mikrotik_tls_ca_file.is_file()
            ):
                raise ValueError(
                    "TIKRA_MIKROTIK_TLS_CA_FILE must point to an existing CA certificate file."
                )

    @classmethod
    def from_environment(cls) -> "Settings":
        debug = env.bool("TIKRA_DEBUG", False)
        configured_ca_provider = env.str("TIKRA_CA_PROVIDER", "routeros")
        if configured_ca_provider not in {"dummy", "routeros"}:
            raise ValueError("TIKRA_CA_PROVIDER must be 'dummy' or 'routeros'.")

        eab_enabled = env.bool("TIKRA_EAB_ENABLED", False)
        skip_validation = env.bool("TIKRA_SKIP_VALIDATION", False)
        eab_kid = env.str("TIKRA_EAB_KID", None)
        eab_hmac_key = env.str("TIKRA_EAB_HMAC_KEY", None)
        eab_profiles: tuple[EabProfile, ...] = ()
        eab_config_path: Path | None = None

        if eab_enabled or skip_validation:
            raw_config_path = env.str("TIKRA_EAB_CONFIG_PATH", None)
            explicit_config_path = bool(
                raw_config_path is not None and raw_config_path.strip()
            )
            config_path = (
                Path(raw_config_path)
                if explicit_config_path and raw_config_path is not None
                else DEFAULT_EAB_CONFIG_PATH
            )
            if config_path.is_file():
                eab_profiles = load_eab_profiles(config_path)
                eab_config_path = config_path
                if eab_kid or eab_hmac_key:
                    logger.warning(
                        "EAB config file %s takes precedence over "
                        "TIKRA_EAB_KID/TIKRA_EAB_HMAC_KEY; env EAB keys are ignored.",
                        config_path,
                    )
                eab_kid = None
                eab_hmac_key = None
            elif explicit_config_path:
                raise ValueError(
                    "TIKRA_EAB_CONFIG_PATH must point to an existing EAB YAML file: "
                    f"{config_path}"
                )
        else:
            eab_kid = None
            eab_hmac_key = None

        listen_hosts, listen_port = http_listener_from_environment()
        return cls(
            base_url=env.url("TIKRA_BASE_URL"),
            skip_validation=skip_validation,
            certificate_validity_days=env.int("TIKRA_CERTIFICATE_VALIDITY_DAYS", 90),
            eab_required=eab_enabled,
            eab_kid=eab_kid,
            eab_hmac_key=eab_hmac_key,
            eab_profiles=eab_profiles,
            eab_config_path=eab_config_path,
            data_dir=env.path("TIKRA_DATA_DIR", Path("/data")),
            allowed_domains=_parse_clean_list(env.list("TIKRA_ALLOWED_DOMAINS", [])),
            dns_resolvers=_parse_clean_list(env.list("TIKRA_DNS_RESOLVERS", [])),
            proxy_trusted_hosts=_parse_clean_list(
                env.list("TIKRA_PROXY_TRUSTED_HOSTS", ["127.0.0.1", "::1"])
            ),
            rate_limit_window_seconds=env.int("TIKRA_RATE_LIMIT_WINDOW_SECONDS", 60),
            rate_limit_ip_global=env.int("TIKRA_RATE_LIMIT_IP_GLOBAL", 120),
            rate_limit_account_global=env.int("TIKRA_RATE_LIMIT_ACCOUNT_GLOBAL", 120),
            rate_limit_ip_mutating=env.int("TIKRA_RATE_LIMIT_IP_MUTATING", 10),
            rate_limit_account_mutating=env.int("TIKRA_RATE_LIMIT_ACCOUNT_MUTATING", 10),
            rate_limit_ip_sensitive=env.int("TIKRA_RATE_LIMIT_IP_SENSITIVE", 30),
            rate_limit_account_sensitive=env.int("TIKRA_RATE_LIMIT_ACCOUNT_SENSITIVE", 30),
            listen_hosts=listen_hosts,
            listen_port=listen_port,
            https_enabled=env.bool("TIKRA_HTTPS_ENABLED", False),
            https_port=env.int("TIKRA_HTTPS_PORT", DEFAULT_HTTPS_PORT),
            https_cert_mode=env.str("TIKRA_HTTPS_CERT_MODE", None),
            https_cert_file=_parse_optional_path(
                env.str("TIKRA_HTTPS_CERT_FILE", None)
            ),
            https_key_file=_parse_optional_path(
                env.str("TIKRA_HTTPS_KEY_FILE", None)
            ),
            debug=debug,
            docs_enabled=env.bool("TIKRA_DOCS_ENABLED", False),
            ca_provider="dummy" if debug else configured_ca_provider,
            mikrotik_url=env.str("TIKRA_MIKROTIK_URL", None),
            mikrotik_user=env.str("TIKRA_MIKROTIK_USER", None),
            mikrotik_password=env.str("TIKRA_MIKROTIK_PASSWORD", None),
            mikrotik_signing_ca_name=env.str(
                "TIKRA_MIKROTIK_SIGNING_CA_NAME", None
            ),
            mikrotik_tls_ca_file=_parse_optional_path(
                env.str("TIKRA_MIKROTIK_TLS_CA_FILE", None)
            ),
            mikrotik_tls_verify=env.bool("TIKRA_MIKROTIK_TLS_VERIFY", True),
            log_level=normalize_log_level(env.str("TIKRA_LOG_LEVEL", "INFO")),
            log_levels=normalize_log_levels(env.str("TIKRA_LOG_LEVELS", "")),
        )

    def build_url(self, endpoint: str) -> str:
        """Returns the full URL for the endpoint without modifying the original base_url."""
        base_path = self.base_url.path.rstrip("/")
        clean_endpoint = "/" + endpoint.lstrip("/")
        updated = self.base_url._replace(
            path=f"{base_path}{clean_endpoint}",
            params="",
            query="",
            fragment="",
        )
        return urlunparse(updated)

    @property
    def mikrotik_rest_url(self) -> str:
        if not self.mikrotik_url:
            raise ValueError("TIKRA_MIKROTIK_URL is not configured.")
        base_url = self.mikrotik_url.rstrip("/")
        if base_url.endswith("/rest"):
            return base_url
        return f"{base_url}/rest"
