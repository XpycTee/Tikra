from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
import os
from pathlib import Path
import tempfile
from typing import Protocol
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from tikra.core.config import Settings
from tikra.core.logging import log_event
from tikra.services.mikrotik import RouterOSCAProvider

logger = logging.getLogger("tikra.app")

MAX_RENEWAL_CHECK_INTERVAL = 12 * 60 * 60
MIN_RENEWAL_CHECK_INTERVAL = 60.0
FAILED_RENEWAL_RETRY_INTERVAL = 60 * 60


class HTTPSCertificateError(RuntimeError):
    """The HTTPS certificate or key cannot be loaded or issued."""


class CSRProvider(Protocol):
    async def sign_csr(self, csr_der: bytes, certificate_name: str): ...


@dataclass(frozen=True)
class CertificateInfo:
    cert_file: Path
    key_file: Path
    hostname: str
    not_before: datetime
    not_after: datetime

    @property
    def lifetime(self) -> timedelta:
        return self.not_after - self.not_before

    @property
    def renewal_threshold(self) -> timedelta:
        return self.lifetime / 3

    @property
    def renew_after(self) -> datetime:
        return self.not_after - self.renewal_threshold

    def is_expired(self, now: datetime | None = None) -> bool:
        return self.not_after <= (now or datetime.now(timezone.utc))

    def needs_renewal(self, now: datetime | None = None) -> bool:
        return self.renew_after <= (now or datetime.now(timezone.utc))


@dataclass(frozen=True)
class CertificateState:
    info: CertificateInfo
    renewed: bool = False


def base_url_hostname(settings: Settings) -> str:
    hostname = settings.base_url.hostname
    if not hostname:
        raise HTTPSCertificateError("TIKRA_BASE_URL does not contain a hostname.")
    return _normalize_hostname(hostname)


def _normalize_hostname(hostname: str) -> str:
    value = hostname.strip().rstrip(".").lower()
    try:
        return value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return value


def _dns_name_matches(pattern: str, hostname: str) -> bool:
    normalized = _normalize_hostname(pattern)
    if normalized == hostname:
        return True
    if not normalized.startswith("*."):
        return False
    suffix = normalized[2:]
    return (
        hostname.endswith("." + suffix)
        and hostname.count(".") == suffix.count(".") + 1
    )


def _certificate_matches_hostname(
    certificate: x509.Certificate,
    hostname: str,
) -> bool:
    try:
        san = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound:
        san = None

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None

    if address is not None:
        if san is not None and address in san.get_values_for_type(x509.IPAddress):
            return True
    elif san is not None:
        if any(
            _dns_name_matches(name, hostname)
            for name in san.get_values_for_type(x509.DNSName)
        ):
            return True

    for attribute in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        value = str(attribute.value)
        if address is not None:
            if value == hostname:
                return True
        elif _dns_name_matches(value, hostname):
            return True
    return False


def _load_certificate(cert_file: Path) -> x509.Certificate:
    try:
        data = cert_file.read_bytes()
    except OSError as exc:
        raise HTTPSCertificateError(
            f"Cannot read HTTPS certificate file '{cert_file}': {exc}"
        ) from exc
    return _load_certificate_bytes(data, cert_file)


def _load_certificate_bytes(data: bytes, source: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError as exc:
        raise HTTPSCertificateError(
            f"HTTPS certificate file '{source}' is not a valid PEM certificate."
        ) from exc


def _load_private_key(key_file: Path):
    try:
        data = key_file.read_bytes()
    except OSError as exc:
        raise HTTPSCertificateError(
            f"Cannot read HTTPS private key file '{key_file}': {exc}"
        ) from exc
    try:
        return serialization.load_pem_private_key(data, password=None)
    except TypeError as exc:
        raise HTTPSCertificateError(
            f"HTTPS private key file '{key_file}' is encrypted; Tikra does not "
            "support encrypted private keys. Decrypt it to an unencrypted PEM "
            "private key before use."
        ) from exc
    except ValueError as exc:
        raise HTTPSCertificateError(
            f"HTTPS private key file '{key_file}' is not a valid PEM private key."
        ) from exc


def _validate_certificate(
    certificate: x509.Certificate,
    private_key,
    cert_file: Path,
    key_file: Path,
    hostname: str,
) -> CertificateInfo:
    certificate_public_key = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_public_key = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if certificate_public_key != private_public_key:
        raise HTTPSCertificateError(
            f"HTTPS certificate '{cert_file}' does not match private key '{key_file}'."
        )
    if not _certificate_matches_hostname(certificate, hostname):
        raise HTTPSCertificateError(
            f"HTTPS certificate '{cert_file}' does not cover hostname '{hostname}'."
        )
    info = CertificateInfo(
        cert_file=cert_file,
        key_file=key_file,
        hostname=hostname,
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
    )
    if info.is_expired():
        raise HTTPSCertificateError(
            f"HTTPS certificate '{cert_file}' expired at "
            f"{info.not_after.isoformat()}."
        )
    return info


def validate_certificate_pair(
    cert_file: Path,
    key_file: Path,
    hostname: str,
) -> CertificateInfo:
    certificate = _load_certificate(cert_file)
    private_key = _load_private_key(key_file)
    return _validate_certificate(
        certificate,
        private_key,
        cert_file,
        key_file,
        hostname,
    )


def calculate_renewal_delay(
    info: CertificateInfo,
    now: datetime | None = None,
) -> float:
    current_time = now or datetime.now(timezone.utc)
    remaining = (info.not_after - current_time).total_seconds()
    threshold = info.renewal_threshold.total_seconds()
    if remaining <= threshold:
        return max(
            MIN_RENEWAL_CHECK_INTERVAL,
            min(FAILED_RENEWAL_RETRY_INTERVAL, remaining / 4),
        )
    until_threshold = remaining - threshold
    return min(
        MAX_RENEWAL_CHECK_INTERVAL,
        max(MIN_RENEWAL_CHECK_INTERVAL, until_threshold / 4),
    )


def _write_atomic(path: Path, data: bytes, mode: int) -> None:
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        raise HTTPSCertificateError(
            f"Cannot create HTTPS certificate directory '{path.parent}': {exc}"
        ) from exc

    temp_name: str | None = None
    try:
        descriptor, temp_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            dir=path.parent,
        )
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, mode)
        os.replace(temp_name, path)
        temp_name = None
    except OSError as exc:
        raise HTTPSCertificateError(
            f"Cannot write HTTPS file '{path}': {exc}"
        ) from exc
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def _generate_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _build_csr(private_key, hostname: str) -> x509.CertificateSigningRequest:
    common_name = hostname if len(hostname) <= 64 else hostname[:64]
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )


class HTTPSInterfaceCertificateManager:
    """Validates, issues, and renews the certificate for Tikra's own HTTPS listener."""

    def __init__(
        self,
        settings: Settings,
        provider: CSRProvider | None = None,
    ) -> None:
        self._settings = settings
        self._provider = provider
        self._hostname = base_url_hostname(settings)
        directory = settings.data_dir / "https"
        self.cert_file = directory / "interface.crt"
        self.key_file = directory / "interface.key"

    async def ensure_certificate(self) -> CertificateState:
        if self._settings.https_cert_mode == "manual":
            cert_file = self._settings.https_cert_file
            key_file = self._settings.https_key_file
            if cert_file is None or key_file is None:
                raise HTTPSCertificateError(
                    "HTTPS certificate and key file paths must be configured."
                )
            info = validate_certificate_pair(cert_file, key_file, self._hostname)
            self._log_loaded(info, "manual")
            return CertificateState(info)

        existing = self._read_existing()
        if existing is not None and not existing.needs_renewal():
            self._log_reused(existing)
            return CertificateState(existing)

        try:
            return await self._issue_certificate()
        except HTTPSCertificateError as exc:
            if existing is not None and not existing.is_expired():
                log_event(
                    logger,
                    logging.WARNING,
                    "app.https.certificate_renewal_failed",
                    hostname=self._hostname,
                    not_after=existing.not_after.isoformat(),
                    error=str(exc),
                )
                return CertificateState(existing)
            raise HTTPSCertificateError(
                f"Cannot issue HTTPS certificate for '{self._hostname}': {exc}"
            ) from exc

    def _provider_instance(self) -> CSRProvider:
        if self._provider is None:
            self._provider = RouterOSCAProvider(self._settings)
        return self._provider

    def _read_existing(self) -> CertificateInfo | None:
        if not self.cert_file.is_file() or not self.key_file.is_file():
            return None
        try:
            return validate_certificate_pair(
                self.cert_file,
                self.key_file,
                self._hostname,
            )
        except HTTPSCertificateError as exc:
            log_event(
                logger,
                logging.WARNING,
                "app.https.existing_certificate_invalid",
                hostname=self._hostname,
                error=str(exc),
            )
            return None

    def _reusable_key(self):
        if not self.key_file.is_file():
            return None
        try:
            return _load_private_key(self.key_file)
        except HTTPSCertificateError:
            try:
                os.chmod(self.key_file, 0o600)
            except OSError:
                pass
            return None

    async def _issue_certificate(self) -> CertificateState:
        private_key = self._reusable_key()
        if private_key is None:
            private_key = _generate_private_key()
            key_pem = private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            _write_atomic(self.key_file, key_pem, 0o600)
        else:
            try:
                os.chmod(self.key_file, 0o600)
            except OSError:
                pass

        csr = _build_csr(private_key, self._hostname)
        certificate_name = f"tikra-{uuid4().hex[:12]}-{self._hostname}"
        try:
            signing_result = await self._provider_instance().sign_csr(
                csr.public_bytes(serialization.Encoding.DER),
                certificate_name,
            )
        except Exception as exc:
            raise HTTPSCertificateError(
                f"RouterOS CA signing failed: {exc}"
            ) from exc

        try:
            chain_pem = signing_result.chain_pem.encode("ascii")
        except (AttributeError, UnicodeEncodeError) as exc:
            raise HTTPSCertificateError(
                "RouterOS CA returned an invalid certificate chain."
            ) from exc
        certificate = _load_certificate_bytes(chain_pem, self.cert_file)
        info = _validate_certificate(
            certificate,
            private_key,
            self.cert_file,
            self.key_file,
            self._hostname,
        )
        _write_atomic(self.cert_file, chain_pem, 0o644)
        log_event(
            logger,
            logging.INFO,
            "app.https.certificate_issued",
            hostname=self._hostname,
            certificate=certificate_name,
            not_after=info.not_after.isoformat(),
            renew_after=info.renew_after.isoformat(),
        )
        return CertificateState(info, renewed=True)

    def _log_loaded(self, info: CertificateInfo, mode: str) -> None:
        log_event(
            logger,
            logging.INFO,
            "app.https.certificate_loaded",
            mode=mode,
            hostname=info.hostname,
            not_after=info.not_after.isoformat(),
            renew_after=info.renew_after.isoformat(),
        )

    def _log_reused(self, info: CertificateInfo) -> None:
        log_event(
            logger,
            logging.INFO,
            "app.https.certificate_reused",
            hostname=info.hostname,
            not_after=info.not_after.isoformat(),
            renew_after=info.renew_after.isoformat(),
        )
