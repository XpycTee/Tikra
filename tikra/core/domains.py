import re

import idna


def normalize_dns_identifier(value: str) -> str:
    """Accept only DNS hostnames in ASCII (including valid IDNA A-labels)."""
    if not value.isascii() or len(value) > 253 or value.endswith("."):
        raise ValueError("Invalid DNS identifier")
    normalized = value.lower()
    hostname = normalized.removeprefix("*.")
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", hostname):
        raise ValueError("Numeric addresses are not DNS identifiers")
    idna.encode(hostname, strict=True)
    return normalized


def normalize_domain_pattern(pattern: str) -> str:
    if not isinstance(pattern, str):
        raise ValueError("Domain allowlist entries must be strings.")
    normalized = pattern.strip().lower()
    if not normalized:
        raise ValueError("Domain allowlist entries must not be empty.")
    if any(character in normalized for character in "?[]{}\\") or any(
        character.isspace() for character in normalized
    ):
        raise ValueError(
            f"Invalid domain allowlist pattern '{pattern}': only DNS names and a "
            "leading '*.' wildcard are supported."
        )
    if "*" in normalized:
        suffix = normalized[2:] if normalized.startswith("*.") else ""
        if not normalized.startswith("*.") or not suffix or "*" in suffix:
            raise ValueError(
                f"Invalid domain allowlist pattern '{pattern}': '*' is only allowed "
                "as a leading '*.' wildcard."
            )
        if suffix.startswith(".") or suffix.endswith("."):
            raise ValueError(
                f"Invalid domain allowlist pattern '{pattern}'."
            )
    elif normalized.startswith(".") or normalized.endswith("."):
        raise ValueError(f"Invalid domain allowlist pattern '{pattern}'.")
    return normalized


def normalize_domain_patterns(patterns: tuple[str, ...]) -> tuple[str, ...]:
    seen: list[str] = []
    for pattern in patterns:
        normalized = normalize_domain_pattern(pattern)
        if normalized not in seen:
            seen.append(normalized)
    return tuple(seen)


def domain_matches_pattern(domain: str, pattern: str) -> bool:
    candidate = domain.strip().lower()
    normalized_pattern = pattern.strip().lower()
    if normalized_pattern.startswith("*."):
        if candidate == normalized_pattern:
            return True
        suffix = normalized_pattern[2:]
        if not suffix or not candidate.endswith(f".{suffix}"):
            return False
        label = candidate[: -(len(suffix) + 1)]
        return bool(label) and "." not in label
    return candidate == normalized_pattern
