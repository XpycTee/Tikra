import base64

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tikra.core.csr import parse_and_validate_csr
from tikra.core.exceptions import AcmeError


def _make_csr(
    domains: list[str] | None = None,
    common_name: str = "example.test",
) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    if domains is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain) for domain in domains]),
            critical=False,
        )
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.DER)


def _encode_csr(csr_der: bytes) -> str:
    return base64.urlsafe_b64encode(csr_der).rstrip(b"=").decode("ascii")


def test_parse_and_validate_csr_accepts_matching_sans_case_insensitively() -> None:
    csr_der = _make_csr(["WWW.Example.test", "api.example.test"])

    parsed = parse_and_validate_csr(
        _encode_csr(csr_der),
        ["www.example.test", "API.EXAMPLE.TEST"],
    )

    assert parsed == csr_der


def test_parse_and_validate_csr_rejects_san_set_mismatch() -> None:
    csr = _encode_csr(_make_csr(["www.example.test", "other.example.test"]))

    with pytest.raises(AcmeError) as exc_info:
        parse_and_validate_csr(csr, ["www.example.test"])

    assert exc_info.value.error_type == "badCSR"


def test_parse_and_validate_csr_uses_common_name_when_san_is_absent() -> None:
    csr_der = _make_csr(common_name="WWW.Example.test")

    assert parse_and_validate_csr(_encode_csr(csr_der), ["www.example.test"]) == csr_der


def test_parse_and_validate_csr_rejects_invalid_der() -> None:
    with pytest.raises(AcmeError) as exc_info:
        parse_and_validate_csr(_encode_csr(b"invalid der"), ["example.test"])

    assert exc_info.value.error_type == "badCSR"


def test_parse_and_validate_csr_rejects_invalid_signature() -> None:
    csr_der = bytearray(_make_csr(["example.test"]))
    csr_der[-1] ^= 1

    with pytest.raises(AcmeError) as exc_info:
        parse_and_validate_csr(_encode_csr(bytes(csr_der)), ["example.test"])

    assert exc_info.value.error_type == "badCSR"
