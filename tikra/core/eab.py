import base64
import binascii
from dataclasses import dataclass, field
import logging
from pathlib import Path
import re
from typing import Any

import yaml

from tikra.core.domains import normalize_domain_patterns
from tikra.core.logging import log_event

logger = logging.getLogger("tikra.auth")

_B64URL_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
_PROFILE_KEYS = {"kid", "hmac_key", "days_valid", "allowed_domains"}
MIN_EAB_HMAC_KEY_BYTES = 32


def decode_eab_hmac_key(value: str) -> bytes:
    if not isinstance(value, str) or not _B64URL_PATTERN.fullmatch(value):
        raise ValueError("EAB HMAC key must be a non-empty base64url string.")
    if len(value) % 4 == 1:
        raise ValueError("EAB HMAC key has an invalid base64url length.")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("EAB HMAC key must be valid base64url.") from exc
    if len(decoded) < MIN_EAB_HMAC_KEY_BYTES:
        raise ValueError(
            "EAB HMAC key must decode to at least "
            f"{MIN_EAB_HMAC_KEY_BYTES} bytes."
        )
    return decoded


@dataclass(frozen=True)
class EabProfile:
    kid: str
    hmac_key: str = field(repr=False)
    days_valid: int | None = None
    allowed_domains: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.kid, str)
            or not self.kid.strip()
            or self.kid != self.kid.strip()
        ):
            raise ValueError("EAB profile kid must be a non-empty string.")
        decode_eab_hmac_key(self.hmac_key)
        if self.days_valid is not None and (
            isinstance(self.days_valid, bool)
            or not isinstance(self.days_valid, int)
            or self.days_valid < 1
        ):
            raise ValueError("EAB profile days_valid must be a positive integer.")
        if self.allowed_domains is not None:
            if isinstance(self.allowed_domains, str):
                raise ValueError(
                    "EAB profile allowed_domains must be a list of strings."
                )
            normalized = normalize_domain_patterns(tuple(self.allowed_domains))
            object.__setattr__(self, "allowed_domains", normalized)

    @property
    def effective_allowed_domains(self) -> tuple[str, ...] | None:
        if self.allowed_domains:
            return self.allowed_domains
        return None


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_mapping(
    loader: _UniqueKeyLoader,
    node: yaml.nodes.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found an unhashable key",
                key_node.start_mark,
            ) from exc
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found duplicate key",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


def load_eab_profiles(path: Path) -> tuple[EabProfile, ...]:
    try:
        raw_text = path.read_text(encoding="utf-8")
        document = yaml.load(raw_text, Loader=_UniqueKeyLoader)
    except OSError as exc:
        raise ValueError(f"Cannot read EAB config '{path}': {exc}") from exc
    except yaml.YAMLError as exc:
        # PyYAML includes a source excerpt that may contain an HMAC key.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        problem = (
            "duplicate key" if getattr(exc, "problem", "") == "found duplicate key"
            else "syntax error"
        )
        raise ValueError(f"Invalid EAB YAML config '{path}'{where}: {problem}") from None

    if not isinstance(document, dict):
        raise ValueError("EAB config must be a mapping containing 'profiles'.")
    unknown_top_level = set(document) - {"profiles"}
    if unknown_top_level:
        raise ValueError(
            "Unknown EAB config key(s): "
            + ", ".join(sorted(str(key) for key in unknown_top_level))
        )
    raw_profiles = document.get("profiles")
    if not isinstance(raw_profiles, list) or not raw_profiles:
        raise ValueError("EAB config 'profiles' must be a non-empty list.")

    profiles: list[EabProfile] = []
    seen_kids: set[str] = set()
    for index, raw_profile in enumerate(raw_profiles, start=1):
        if not isinstance(raw_profile, dict):
            raise ValueError(f"EAB profile #{index} must be a mapping.")
        unknown_keys = set(raw_profile) - _PROFILE_KEYS
        if unknown_keys:
            raise ValueError(
                f"Unknown key(s) in EAB profile #{index}: "
                + ", ".join(sorted(str(key) for key in unknown_keys))
            )
        kid = raw_profile.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            raise ValueError(f"EAB profile #{index} requires a non-empty 'kid'.")
        if "hmac_key" not in raw_profile or not isinstance(
            raw_profile.get("hmac_key"), str
        ):
            raise ValueError(
                f"EAB profile #{index} requires a string 'hmac_key'."
            )
        days_valid = raw_profile.get("days_valid")
        if days_valid is not None and (
            isinstance(days_valid, bool)
            or not isinstance(days_valid, int)
            or days_valid < 1
        ):
            raise ValueError(
                f"EAB profile '{kid}' days_valid must be a positive integer."
            )
        raw_domains = raw_profile.get("allowed_domains")
        allowed_domains: tuple[str, ...] | None = None
        if raw_domains is not None:
            if not isinstance(raw_domains, list):
                raise ValueError(
                    f"EAB profile '{kid}' allowed_domains must be a list."
                )
            if any(not isinstance(item, str) for item in raw_domains):
                raise ValueError(
                    f"EAB profile '{kid}' allowed_domains entries must be strings."
                )
            try:
                allowed_domains = normalize_domain_patterns(tuple(raw_domains))
            except ValueError as exc:
                raise ValueError(
                    f"EAB profile '{kid}' allowed_domains: {exc}"
                ) from exc
        try:
            profile = EabProfile(
                kid=kid,
                hmac_key=raw_profile["hmac_key"],
                days_valid=days_valid,
                allowed_domains=allowed_domains,
            )
        except ValueError as exc:
            raise ValueError(f"EAB profile #{index}: {exc}") from exc
        if profile.kid in seen_kids:
            raise ValueError(f"Duplicate EAB profile kid '{profile.kid}'.")
        seen_kids.add(profile.kid)
        profiles.append(profile)
    return tuple(profiles)


class EabProfileStore:
    def __init__(
        self,
        path: Path | None,
        initial_profiles: tuple[EabProfile, ...],
    ) -> None:
        self._path = path
        self._profiles = tuple(initial_profiles)
        self._signature = self._stat_signature()

    def _stat_signature(self) -> tuple[int, int, int] | None:
        if self._path is None:
            return None
        try:
            stat = self._path.stat()
        except OSError:
            return None
        return (stat.st_ino, stat.st_mtime_ns, stat.st_size)

    def get_profiles(self) -> tuple[EabProfile, ...]:
        if self._path is None:
            return self._profiles
        signature = self._stat_signature()
        if signature == self._signature:
            return self._profiles
        self._signature = signature
        if signature is None:
            if self._profiles:
                log_event(
                    logger,
                    logging.WARNING,
                    "auth.eab.config_missing",
                    path=str(self._path),
                )
            self._profiles = ()
            return self._profiles
        try:
            profiles = load_eab_profiles(self._path)
        except ValueError:
            log_event(
                logger,
                logging.ERROR,
                "auth.eab.config_reload_failed",
                path=str(self._path),
            )
            return self._profiles
        self._profiles = profiles
        log_event(
            logger,
            logging.INFO,
            "auth.eab.config_reloaded",
            path=str(self._path),
            profiles=len(profiles),
        )
        return self._profiles
