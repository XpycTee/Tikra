import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

from tikra.services.mikrotik import DummyCAProvider


def _make_csr(domain: str, *, include_san: bool) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    )
    if include_san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain)]),
            critical=False,
        )
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.DER)


@pytest.mark.asyncio
async def test_dummy_ca_signs_csr_and_preserves_san() -> None:
    provider = DummyCAProvider()

    chain = await provider.sign_csr(_make_csr("www.example.test", include_san=True))
    pem_end = b"-----END CERTIFICATE-----"
    certificates = [
        x509.load_pem_x509_certificate(block + pem_end)
        for block in chain.encode().split(pem_end)
        if b"-----BEGIN CERTIFICATE-----" in block
    ]

    assert len(certificates) == 2
    leaf = certificates[0]
    assert leaf.subject == x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "www.example.test")]
    )
    assert leaf.issuer == certificates[1].subject
    san = leaf.extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    ).value
    assert san.get_values_for_type(x509.DNSName) == ["www.example.test"]


@pytest.mark.asyncio
async def test_dummy_ca_signs_csr_without_san() -> None:
    provider = DummyCAProvider()

    chain = await provider.sign_csr(_make_csr("example.test", include_san=False))
    leaf = x509.load_pem_x509_certificate(chain.encode())

    with pytest.raises(x509.ExtensionNotFound):
        leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
