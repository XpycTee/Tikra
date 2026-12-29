from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID
import pytest

from tikra.core.config import Settings
from tikra.services.https_cert import (
    CertificateInfo,
    HTTPSInterfaceCertificateManager,
    HTTPSCertificateError,
    calculate_renewal_delay,
    validate_certificate_pair,
)
from tikra.services.mikrotik import DummyCAProvider, RouterOSCAError


def _make_certificate_pair(
    cert_file: Path,
    key_file: Path,
    hostname: str,
    *,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> None:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=365))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    san_values: list[x509.GeneralName]
    try:
        import ipaddress

        san_values = [x509.IPAddress(ipaddress.ip_address(hostname))]
    except ValueError:
        san_values = [x509.DNSName(hostname)]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(minutes=5))
        .not_valid_after(not_after or now + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName(san_values), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _routeros_https_settings(tmp_path: Path) -> Settings:
    return Settings(
        base_url=urlparse("https://ra.example.test:8443"),
        data_dir=tmp_path,
        ca_provider="routeros",
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
        https_enabled=True,
        https_cert_mode="auto",
        https_port=8443,
    )


def _file_https_settings(tmp_path: Path, cert_file: Path, key_file: Path) -> Settings:
    return Settings(
        base_url=urlparse("https://ra.example.test:8443"),
        data_dir=tmp_path / "data",
        debug=True,
        https_enabled=True,
        https_cert_mode="manual",
        https_cert_file=cert_file,
        https_key_file=key_file,
        https_port=8443,
    )


class RecordingProvider:
    def __init__(self, validity_days: int = 90) -> None:
        self.delegate = DummyCAProvider(validity_days)
        self.requests: list[x509.CertificateSigningRequest] = []
        self.names: list[str] = []

    async def sign_csr(
        self,
        csr_der: bytes,
        certificate_name: str,
        *,
        validity_days: int | None = None,
    ):
        self.requests.append(x509.load_der_x509_csr(csr_der))
        self.names.append(certificate_name)
        return await self.delegate.sign_csr(
            csr_der,
            certificate_name,
            validity_days=validity_days,
        )


class FailingProvider:
    async def sign_csr(
        self,
        csr_der: bytes,
        certificate_name: str,
        *,
        validity_days: int | None = None,
    ):
        raise RouterOSCAError("RouterOS is unreachable")


@pytest.mark.asyncio
async def test_file_mode_accepts_matching_certificate_and_key(
    tmp_path: Path,
) -> None:
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    _make_certificate_pair(cert_file, key_file, "ra.example.test")
    settings = _file_https_settings(tmp_path, cert_file, key_file)
    manager = HTTPSInterfaceCertificateManager(settings)

    state = await manager.ensure_certificate()

    assert state.renewed is False
    assert state.info.cert_file == cert_file
    assert state.info.key_file == key_file
    assert state.info.hostname == "ra.example.test"


def test_validate_certificate_pair_rejects_mismatched_key(tmp_path: Path) -> None:
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    other_key_file = tmp_path / "other.key"
    _make_certificate_pair(cert_file, key_file, "ra.example.test")
    _make_certificate_pair(tmp_path / "other.crt", other_key_file, "ra.example.test")

    with pytest.raises(HTTPSCertificateError, match="does not match private key"):
        validate_certificate_pair(cert_file, other_key_file, "ra.example.test")


def test_validate_certificate_pair_rejects_expired_certificate(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    _make_certificate_pair(
        cert_file,
        key_file,
        "ra.example.test",
        not_before=now - timedelta(days=90),
        not_after=now - timedelta(days=1),
    )

    with pytest.raises(HTTPSCertificateError, match="expired"):
        validate_certificate_pair(cert_file, key_file, "ra.example.test")


def test_validate_certificate_pair_rejects_hostname_mismatch(tmp_path: Path) -> None:
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    _make_certificate_pair(cert_file, key_file, "other.example.test")

    with pytest.raises(HTTPSCertificateError, match="does not cover hostname"):
        validate_certificate_pair(cert_file, key_file, "ra.example.test")


def test_validate_certificate_pair_accepts_wildcard_and_ip_hostnames(
    tmp_path: Path,
) -> None:
    wildcard_cert = tmp_path / "wildcard.crt"
    wildcard_key = tmp_path / "wildcard.key"
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ra.example.test")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("*.example.test")]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    wildcard_cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    wildcard_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    assert validate_certificate_pair(
        wildcard_cert, wildcard_key, "ra.example.test"
    ).hostname == "ra.example.test"
    with pytest.raises(HTTPSCertificateError, match="does not cover hostname"):
        validate_certificate_pair(wildcard_cert, wildcard_key, "a.b.example.test")

    ip_cert = tmp_path / "ip.crt"
    ip_key = tmp_path / "ip.key"
    _make_certificate_pair(ip_cert, ip_key, "192.0.2.10")
    assert validate_certificate_pair(ip_cert, ip_key, "192.0.2.10").hostname == "192.0.2.10"


@pytest.mark.asyncio
async def test_routeros_manager_issues_certificate_and_private_key(
    tmp_path: Path,
) -> None:
    settings = _routeros_https_settings(tmp_path)
    provider = RecordingProvider()
    manager = HTTPSInterfaceCertificateManager(settings, provider=provider)

    state = await manager.ensure_certificate()

    assert state.renewed is True
    assert manager.cert_file.is_file()
    assert manager.key_file.is_file()
    assert manager.key_file.stat().st_mode & 0o777 == 0o600
    assert state.info.hostname == "ra.example.test"
    assert len(provider.requests) == 1
    csr = provider.requests[0]
    assert csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "ra.example.test"
    san = csr.extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    ).value
    assert san.get_values_for_type(x509.DNSName) == ["ra.example.test"]
    assert re.fullmatch(
        r"tikra-[0-9a-f]{12}-ra\.example\.test",
        provider.names[0],
    )


@pytest.mark.asyncio
async def test_auto_https_uses_only_san_for_long_hostname(tmp_path: Path) -> None:
    hostname = 'a' * 60 + '.example.test'
    settings = replace(
        _routeros_https_settings(tmp_path), base_url=urlparse(f"https://{hostname}:8443")
    )
    provider = RecordingProvider()
    state = await HTTPSInterfaceCertificateManager(settings, provider).ensure_certificate()
    assert state.info.hostname == hostname
    csr = provider.requests[0]
    assert not csr.subject
    assert csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).critical


@pytest.mark.asyncio
async def test_routeros_manager_reuses_valid_certificate_without_signing(
    tmp_path: Path,
) -> None:
    settings = _routeros_https_settings(tmp_path)
    first_provider = RecordingProvider()
    await HTTPSInterfaceCertificateManager(
        settings, provider=first_provider
    ).ensure_certificate()
    key_bytes = (tmp_path / "https" / "interface.key").read_bytes()

    second_provider = RecordingProvider()
    state = await HTTPSInterfaceCertificateManager(
        settings, provider=second_provider
    ).ensure_certificate()

    assert state.renewed is False
    assert second_provider.requests == []
    assert (tmp_path / "https" / "interface.key").read_bytes() == key_bytes


@pytest.mark.asyncio
async def test_routeros_manager_renews_when_one_third_lifetime_remains(
    tmp_path: Path,
) -> None:
    settings = _routeros_https_settings(tmp_path)
    now = datetime.now(timezone.utc)
    https_dir = tmp_path / "https"
    https_dir.mkdir()
    cert_file = https_dir / "interface.crt"
    key_file = https_dir / "interface.key"
    _make_certificate_pair(
        cert_file,
        key_file,
        "ra.example.test",
        not_before=now - timedelta(days=89),
        not_after=now + timedelta(days=1),
    )
    old_key = key_file.read_bytes()
    old_cert = cert_file.read_bytes()
    provider = RecordingProvider(validity_days=90)
    manager = HTTPSInterfaceCertificateManager(settings, provider=provider)

    state = await manager.ensure_certificate()

    assert state.renewed is True
    assert len(provider.requests) == 1
    assert key_file.read_bytes() == old_key
    assert cert_file.read_bytes() != old_cert


@pytest.mark.asyncio
async def test_routeros_manager_keeps_existing_certificate_when_renewal_fails(
    tmp_path: Path,
) -> None:
    settings = _routeros_https_settings(tmp_path)
    now = datetime.now(timezone.utc)
    https_dir = tmp_path / "https"
    https_dir.mkdir()
    cert_file = https_dir / "interface.crt"
    key_file = https_dir / "interface.key"
    _make_certificate_pair(
        cert_file,
        key_file,
        "ra.example.test",
        not_before=now - timedelta(days=89),
        not_after=now + timedelta(days=1),
    )
    old_cert = cert_file.read_bytes()
    manager = HTTPSInterfaceCertificateManager(settings, provider=FailingProvider())

    state = await manager.ensure_certificate()

    assert state.renewed is False
    assert cert_file.read_bytes() == old_cert
    assert state.info.cert_file == cert_file


@pytest.mark.asyncio
async def test_routeros_manager_fails_without_valid_certificate_when_signing_fails(
    tmp_path: Path,
) -> None:
    settings = _routeros_https_settings(tmp_path)
    manager = HTTPSInterfaceCertificateManager(settings, provider=FailingProvider())

    with pytest.raises(HTTPSCertificateError, match="Cannot issue HTTPS certificate") as error:
        await manager.ensure_certificate()
    assert "RouterOS is unreachable" not in str(error.value)


def test_calculate_renewal_delay_adapts_to_certificate_lifetime() -> None:
    now = datetime.now(timezone.utc)

    def info(lifetime: timedelta, remaining: timedelta) -> CertificateInfo:
        return CertificateInfo(
            cert_file=Path("/tmp/interface.crt"),
            key_file=Path("/tmp/interface.key"),
            hostname="ra.example.test",
            not_before=now - (lifetime - remaining),
            not_after=now + remaining,
        )

    assert calculate_renewal_delay(info(timedelta(days=90), timedelta(days=90)), now) == 12 * 3600
    assert calculate_renewal_delay(info(timedelta(days=3), timedelta(days=3)), now) == 12 * 3600
    assert calculate_renewal_delay(info(timedelta(days=1), timedelta(days=1)), now) == 4 * 3600
    assert calculate_renewal_delay(info(timedelta(days=3), timedelta(days=1)), now) == 3600
    assert calculate_renewal_delay(info(timedelta(days=3), timedelta(hours=1)), now) == 15 * 60
    assert calculate_renewal_delay(info(timedelta(days=3), timedelta(seconds=-1)), now) == 60


def test_validate_certificate_pair_rejects_encrypted_private_key(
    tmp_path: Path,
) -> None:
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    _make_certificate_pair(cert_file, key_file, "ra.example.test")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"export-passphrase"),
        )
    )

    with pytest.raises(
        HTTPSCertificateError,
        match="encrypted; Tikra does not support encrypted private keys",
    ):
        validate_certificate_pair(cert_file, key_file, "ra.example.test")
