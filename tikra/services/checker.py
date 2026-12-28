import asyncio
import base64
import hashlib
import logging
import ssl
import time

from cryptography import x509
from cryptography.x509.oid import ExtensionOID
import dns.asyncresolver
import httpx2

from tikra.core.domains import domain_matches_pattern
from tikra.core.exceptions import AcmeError
from tikra.core.logging import log_event

logger = logging.getLogger("tikra.validation")

ACME_TLS_ALPN_PROTOCOL = "acme-tls/1"
ACME_IDENTIFIER_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.31")
TLS_ALPN_TIMEOUT_SECONDS = 10.0


def is_domain_allowed(domain: str, allowed_patterns: tuple[str, ...]) -> bool:
    """Checks whether the domain matches an allowlist pattern.

    A leading ``*.`` pattern matches exactly one subdomain label (and the
    wildcard identifier itself), not the apex or deeper subdomains.
    """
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

    for pattern in allowed_patterns:
        clean_pattern = pattern.strip().lower()
        if not clean_pattern:
            continue
        if domain_matches_pattern(domain, clean_pattern):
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


def _create_tls_alpn_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols([ACME_TLS_ALPN_PROTOCOL])
    return context


def _validate_tls_alpn_certificate(
    domain: str,
    token: str,
    thumbprint: str,
    certificate_der: bytes,
) -> None:
    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
    except ValueError as exc:
        raise AcmeError(
            "incorrectResponse",
            f"TLS-ALPN-01 certificate is not valid DER: {exc}",
        ) from exc

    try:
        subject_alt_name = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound as exc:
        raise AcmeError(
            "incorrectResponse",
            "TLS-ALPN-01 certificate has no subjectAltName extension",
        ) from exc
    except x509.DuplicateExtension as exc:
        raise AcmeError(
            "incorrectResponse",
            "TLS-ALPN-01 certificate has duplicate subjectAltName extensions",
        ) from exc

    names = list(subject_alt_name)
    expected_domain = domain.rstrip(".").lower()
    if (
        len(names) != 1
        or not isinstance(names[0], x509.DNSName)
        or names[0].value.rstrip(".").lower() != expected_domain
    ):
        raise AcmeError(
            "incorrectResponse",
            f"TLS-ALPN-01 certificate subjectAltName does not match {domain}",
        )

    try:
        acme_identifier = certificate.extensions.get_extension_for_oid(
            ACME_IDENTIFIER_OID
        )
    except x509.ExtensionNotFound as exc:
        raise AcmeError(
            "incorrectResponse",
            "TLS-ALPN-01 certificate has no acmeIdentifier extension",
        ) from exc
    except x509.DuplicateExtension as exc:
        raise AcmeError(
            "incorrectResponse",
            "TLS-ALPN-01 certificate has duplicate acmeIdentifier extensions",
        ) from exc

    if not acme_identifier.critical:
        raise AcmeError(
            "incorrectResponse",
            "TLS-ALPN-01 acmeIdentifier extension is not critical",
        )

    key_authorization = f"{token}.{thumbprint}".encode("utf-8")
    expected_digest = hashlib.sha256(key_authorization).digest()
    # RFC 8737 requires the DER encoding of Authorization, an OCTET STRING
    # containing the fixed 32-byte SHA-256 digest: 04 20 <digest>.
    expected_value = b"\x04\x20" + expected_digest
    if (
        not isinstance(acme_identifier.value, x509.UnrecognizedExtension)
        or acme_identifier.value.value != expected_value
    ):
        raise AcmeError("incorrectResponse", "TLS-ALPN-01 acmeIdentifier digest mismatch")


async def verify_tls_alpn_01(
    domain: str,
    token: str,
    thumbprint: str,
    port: int = 443,
) -> None:
    """Checks the TLS-ALPN-01 challenge per RFC 8737."""
    started_at = time.perf_counter()
    log_event(
        logger,
        logging.DEBUG,
        "validation.tlsalp01.start",
        domain=domain,
        port=port,
    )

    def _failure(detail: str, *, error_type: str, reason: str) -> AcmeError:
        log_event(
            logger,
            logging.DEBUG,
            "validation.tlsalp01.result",
            domain=domain,
            port=port,
            result="failed",
            reason=reason,
            error_type=error_type,
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        return AcmeError(error_type, detail)

    context = _create_tls_alpn_context()
    writer: asyncio.StreamWriter | None = None

    try:
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    domain,
                    port,
                    ssl=context,
                    server_hostname=domain,
                    ssl_handshake_timeout=TLS_ALPN_TIMEOUT_SECONDS,
                ),
                timeout=TLS_ALPN_TIMEOUT_SECONDS,
            )
        except ssl.SSLError as exc:
            raise _failure(
                f"TLS-ALPN-01 handshake failed for {domain}: {exc}",
                error_type="tls",
                reason="tls_handshake",
            ) from exc
        except (OSError, TimeoutError) as exc:
            reason = "timeout" if isinstance(exc, TimeoutError) else "connection"
            raise _failure(
                f"TLS-ALPN-01 connection failed for {domain}: {exc}",
                error_type="connection",
                reason=reason,
            ) from exc

        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            raise _failure(
                f"TLS-ALPN-01 connection has no TLS session for {domain}",
                error_type="tls",
                reason="tls_session",
            )

        negotiated_protocol = ssl_object.selected_alpn_protocol()
        if negotiated_protocol != ACME_TLS_ALPN_PROTOCOL:
            raise _failure(
                "TLS-ALPN-01 negotiated ALPN "
                f"{negotiated_protocol or 'none'}, expected {ACME_TLS_ALPN_PROTOCOL}",
                error_type="tls",
                reason="alpn_mismatch",
            )

        certificate_der = ssl_object.getpeercert(binary_form=True)
        if not certificate_der:
            raise _failure(
                f"TLS-ALPN-01 server did not present a certificate for {domain}",
                error_type="incorrectResponse",
                reason="missing_certificate",
            )

        try:
            _validate_tls_alpn_certificate(domain, token, thumbprint, certificate_der)
        except AcmeError as exc:
            raise _failure(
                exc.detail,
                error_type=exc.error_type,
                reason="certificate",
            ) from exc

        log_event(
            logger,
            logging.DEBUG,
            "validation.tlsalp01.result",
            domain=domain,
            port=port,
            result="ok",
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, TimeoutError):
                pass
