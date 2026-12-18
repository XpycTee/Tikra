import base64
import fnmatch
import hashlib
import logging
import time

import dns.asyncresolver
import httpx2

from tikra.core.exceptions import AcmeError
from tikra.core.logging import log_event

logger = logging.getLogger("tikra.validation")


def is_domain_allowed(domain: str, allowed_patterns: tuple[str, ...]) -> bool:
    """Checks whether the domain matches the mask from TIKRA_ALLOWED_DOMAINS."""
    if not allowed_patterns:
        log_event(
            logger,
            logging.DEBUG,
            "validation.domain.allowlist",
            domain=domain,
            result="allowed",
            patterns=0,
        )
        return True

    # We remove the "*." prefix when checking the wildcard name itself, if the mask is "*.home.lan"
    clean_domain = domain.removeprefix("*.").lower()
    for pattern in allowed_patterns:
        clean_pattern = pattern.strip().lower()
        if not clean_pattern:
            continue
        if fnmatch.fnmatch(domain.lower(), clean_pattern) or fnmatch.fnmatch(clean_domain, clean_pattern.removeprefix("*.")):
            log_event(
                logger,
                logging.DEBUG,
                "validation.domain.allowlist",
                domain=domain,
                result="allowed",
                patterns=len(allowed_patterns),
            )
            return True
    log_event(
        logger,
        logging.DEBUG,
        "validation.domain.allowlist",
        domain=domain,
        result="denied",
        patterns=len(allowed_patterns),
    )
    return False


async def verify_http01(domain: str, token: str, thumbprint: str) -> None:
    """Checks HTTP-01 challenge per RFC 8555 Section 8.3."""
    expected_key_auth = f"{token}.{thumbprint}"
    challenge_url = f"http://{domain}/.well-known/acme-challenge/{token}"
    started_at = time.perf_counter()
    log_event(
        logger,
        logging.DEBUG,
        "validation.http01.start",
        domain=domain,
    )

    try:
        async with httpx2.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            resp = await client.get(challenge_url)
    except httpx2.RequestError as exc:
        log_event(
            logger,
            logging.DEBUG,
            "validation.http01.result",
            domain=domain,
            result="failed",
            reason="connection",
            error_type=type(exc).__name__,
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        raise AcmeError("connection", f"HTTP-01 connection failed for {domain}: {exc}") from exc

    log_event(
        logger,
        logging.DEBUG,
        "validation.http01.response",
        domain=domain,
        status_code=resp.status_code,
        duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
    )

    if resp.status_code != 200:
        log_event(
            logger,
            logging.DEBUG,
            "validation.http01.result",
            domain=domain,
            result="failed",
            reason="status",
            status_code=resp.status_code,
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        raise AcmeError("incorrectResponse", f"HTTP-01 returned status {resp.status_code}")

    if resp.text.strip() != expected_key_auth:
        log_event(
            logger,
            logging.DEBUG,
            "validation.http01.result",
            domain=domain,
            result="failed",
            reason="key_authorization_mismatch",
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        raise AcmeError("incorrectResponse", "HTTP-01 key authorization mismatch")

    log_event(
        logger,
        logging.DEBUG,
        "validation.http01.result",
        domain=domain,
        result="ok",
        duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
    )


async def verify_dns01(
    domain: str,
    token: str,
    thumbprint: str,
    resolvers: tuple[str, ...] = (),
) -> None:
    """Checks the DNS-01 challenge according to RFC 8555 Section 8.4."""
    key_auth = f"{token}.{thumbprint}".encode("utf-8")
    digest = hashlib.sha256(key_auth).digest()
    expected_txt = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    record_name = f"_acme-challenge.{domain.removeprefix('*.')}"
    resolver = dns.asyncresolver.Resolver()
    if resolvers:
        resolver.nameservers = list(resolvers)

    started_at = time.perf_counter()
    log_event(
        logger,
        logging.DEBUG,
        "validation.dns01.start",
        domain=domain,
        record_name=record_name,
        resolvers=len(resolvers),
    )

    try:
        answers = await resolver.resolve(record_name, "TXT")
    except Exception as exc:
        log_event(
            logger,
            logging.DEBUG,
            "validation.dns01.result",
            domain=domain,
            record_name=record_name,
            result="failed",
            reason="dns_lookup",
            error_type=type(exc).__name__,
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        raise AcmeError("dns", f"DNS-01 lookup failed for {record_name}: {exc}") from exc

    found_records: list[str] = []
    for rdata in answers:
        # A TXT record can consist of several line chunks
        txt_value = b"".join(rdata.strings).decode("utf-8", errors="ignore")
        found_records.append(txt_value)

    log_event(
        logger,
        logging.DEBUG,
        "validation.dns01.response",
        domain=domain,
        record_name=record_name,
        answers=len(found_records),
        duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
    )

    if expected_txt not in found_records:
        log_event(
            logger,
            logging.DEBUG,
            "validation.dns01.result",
            domain=domain,
            record_name=record_name,
            result="failed",
            reason="txt_mismatch",
            answers=len(found_records),
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        raise AcmeError(
            "incorrectResponse",
            f"DNS-01 TXT mismatch for {record_name}: expected {expected_txt}",
        )

    log_event(
        logger,
        logging.DEBUG,
        "validation.dns01.result",
        domain=domain,
        record_name=record_name,
        result="ok",
        duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
    )
