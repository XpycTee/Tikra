from dataclasses import dataclass
import ipaddress
from pathlib import Path
from urllib.parse import ParseResult, urlunparse

from environs import Env

env = Env()
env.read_env()


def _parse_clean_list(raw_items: list[str]) -> tuple[str, ...]:
    return tuple(item.strip() for item in raw_items if item.strip())


@dataclass(frozen=True)
class Settings:
    base_url: ParseResult
    skip_validation: bool = False 
    eab_required: bool = False
    eab_kid: str | None = None
    eab_hmac_key: str | None = None
    data_dir: Path = Path("/data")
    allowed_domains: tuple[str, ...] = ()
    dns_resolvers: tuple[str, ...] = ()
    debug: bool = False

    def __post_init__(self) -> None:
        # In whitelist mode, EAB is forcibly enabled even if TIKRA_EAB_ENABLED is not set
        if self.skip_validation and not self.eab_required:
            object.__setattr__(self, "eab_required", True)

        # Verify that the EAB keys are actually passed when EAB is active
        if self.eab_required and (not self.eab_kid or not self.eab_hmac_key):
            raise ValueError(
                "TIKRA_EAB_KID and TIKRA_EAB_HMAC_KEY must be set when EAB or skip_validation is enabled."
            )

        for resolver_ip in self.dns_resolvers:
            try:
                ipaddress.ip_address(resolver_ip)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid IP address in TIKRA_DNS_RESOLVERS: '{resolver_ip}'"
                ) from exc

    @classmethod
    def from_environment(cls) -> "Settings":
        return cls(
            base_url=env.url("TIKRA_BASE_URL"),
            skip_validation=env.bool("TIKRA_SKIP_VALIDATION", False),
            eab_required=env.bool("TIKRA_EAB_ENABLED", False),
            eab_kid=env.str("TIKRA_EAB_KID", None),
            eab_hmac_key=env.str("TIKRA_EAB_HMAC_KEY", None),
            data_dir=env.path("TIKRA_DATA_DIR", Path("/data")),
            allowed_domains=_parse_clean_list(env.list("TIKRA_ALLOWED_DOMAINS", [])),
            dns_resolvers=_parse_clean_list(env.list("TIKRA_DNS_RESOLVERS", [])),
        )

    @property
    def debug_payloads(self) -> bool:
        """Whether request payload summaries may be written to the logs."""
        return self.debug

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