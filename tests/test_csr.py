import base64
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

from tikra.core.csr import parse_and_validate_csr, validate_leaf_certificate
from tikra.core.exceptions import AcmeError


def _san(*names: x509.GeneralName) -> x509.SubjectAlternativeName:
    return x509.SubjectAlternativeName([x509.DNSName("example.test"), *names])


def _usage(cert_sign: bool = False, crl_sign: bool = False) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=cert_sign,
        crl_sign=crl_sign,
        encipher_only=False,
        decipher_only=False,
    )


def _subject(common_names: tuple[str, ...]) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn) for cn in common_names])


def _make_csr(
    *extensions: x509.ExtensionType, common_names: tuple[str, ...] = ()
) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(_subject(common_names))
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.DER)


def _make_certificate(
    *extensions: x509.ExtensionType, common_names: tuple[str, ...] = ()
) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_subject(common_names))
        .issuer_name(_subject(("Test CA",)))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
    )
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    return builder.sign(key, hashes.SHA256())


def _encode_csr(csr_der: bytes) -> str:
    return base64.urlsafe_b64encode(csr_der).rstrip(b"=").decode("ascii")


@pytest.mark.parametrize("common_names", [(), ("WWW.example.test",)])
def test_matching_tls_csr(common_names: tuple[str, ...]) -> None:
    csr_der = _make_csr(
        x509.SubjectAlternativeName(
            [x509.DNSName("WWW.Example.test"), x509.DNSName("api.example.test")]
        ),
        x509.BasicConstraints(ca=False, path_length=None),
        _usage(),
        x509.ExtendedKeyUsage(
            [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
        ),
        x509.TLSFeature([x509.TLSFeatureType.status_request]),
        common_names=common_names,
    )
    parsed = parse_and_validate_csr(
        _encode_csr(csr_der), ["www.example.test", "API.EXAMPLE.TEST"]
    )
    assert parsed == csr_der


@pytest.mark.parametrize(
    ("extensions", "common_names"),
    [
        ([], ("example.test",)),
        ([x509.SubjectAlternativeName([x509.DNSName("other.test")])], ()),
        ([_san(x509.DNSName("other.test"))], ()),
        ([_san(x509.IPAddress(ip_address("192.0.2.1")))], ()),
        ([_san(x509.RFC822Name("admin@example.test"))], ()),
        ([_san(x509.UniformResourceIdentifier("https://example.test"))], ()),
        ([_san()], ("other.test",)),
        ([_san()], ("example.test", "example.test")),
        ([_san(), x509.BasicConstraints(ca=True, path_length=None)], ()),
        ([_san(), _usage(cert_sign=True)], ()),
        ([_san(), _usage(crl_sign=True)], ()),
    ],
)
def test_reject_unauthorized_csr_and_signed_leaf(
    extensions: list[x509.ExtensionType], common_names: tuple[str, ...]
) -> None:
    csr = _make_csr(*extensions, common_names=common_names)
    with pytest.raises(AcmeError) as error:
        parse_and_validate_csr(_encode_csr(csr), ["example.test"])
    assert error.value.error_type == "badCSR"

    cert = _make_certificate(*extensions, common_names=common_names)
    with pytest.raises(AcmeError) as error:
        validate_leaf_certificate(cert, ["example.test"])
    assert error.value.error_type == "serverInternal"


def test_signed_leaf_allows_issuer_extensions() -> None:
    cert = _make_certificate(
        _san(), x509.SubjectKeyIdentifier(b"issuer-added"), common_names=("EXAMPLE.TEST",)
    )
    validate_leaf_certificate(cert, ["example.test"])
    with pytest.raises(AcmeError):
        validate_leaf_certificate(cert, ["example.test", "missing.test"])


@pytest.mark.parametrize(
    "extension",
    [
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CODE_SIGNING]),
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE]),
        x509.NameConstraints([x509.DNSName("example.test")], None),
        x509.SubjectKeyIdentifier(b"untrusted"),
        x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), b"unknown"),
        x509.UnrecognizedExtension(ExtensionOID.BASIC_CONSTRAINTS, b"invalid DER"),
    ],
)
def test_reject_invalid_requested_extension(extension: x509.ExtensionType) -> None:
    csr = _make_csr(_san(), extension)
    with pytest.raises(AcmeError) as error:
        parse_and_validate_csr(_encode_csr(csr), ["example.test"])
    assert error.value.error_type == "badCSR"


def test_reject_alternate_extension_request() -> None:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(_san(), critical=True)
        .add_attribute(x509.ObjectIdentifier("1.3.6.1.4.1.311.2.1.14"), b"alternate")
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    with pytest.raises(AcmeError) as error:
        parse_and_validate_csr(
            _encode_csr(csr.public_bytes(serialization.Encoding.DER)), ["example.test"]
        )
    assert error.value.error_type == "badCSR"


def test_malformed_csr_errors_are_sanitized() -> None:
    csr = _make_csr(_san())
    invalid_signature = csr[:-1] + bytes([csr[-1] ^ 1])
    for encoded in (
        _encode_csr(b"invalid DER"),
        _encode_csr(invalid_signature),
        _encode_csr(csr) + "!!!!",
    ):
        with pytest.raises(AcmeError) as error:
            parse_and_validate_csr(encoded, ["example.test"])
        assert error.value.error_type == "badCSR"
        assert error.value.detail == "Invalid or unauthorized certificate request"
