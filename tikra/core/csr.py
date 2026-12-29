import base64

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tikra.core.exceptions import AcmeError
from tikra.core.security import b64url_decode


_EXTENSION_REQUEST = x509.ObjectIdentifier("1.2.840.113549.1.9.14")
_MS_EXTENSION_REQUEST = x509.ObjectIdentifier("1.3.6.1.4.1.311.2.1.14")
_CSR_EXTENSIONS = (
    x509.SubjectAlternativeName,
    x509.BasicConstraints,
    x509.KeyUsage,
    x509.ExtendedKeyUsage,
    x509.TLSFeature,
)
_TLS_PURPOSES = {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH}


def _validate_leaf(
    subject: x509.Name, extensions: x509.Extensions, expected_domains: list[str]
) -> None:
    expected = {domain.lower() for domain in expected_domains}
    san = extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if not expected or any(not isinstance(name, x509.DNSName) for name in san):
        raise ValueError("DNS identifiers required")
    if {name.value.lower() for name in san} != expected:
        raise ValueError("Subject alternative names do not match the order")

    common_names = subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(common_names) > 1 or any(
        not attr.value.isascii() or attr.value.lower() not in expected
        for attr in common_names
    ):
        raise ValueError("Invalid common name")

    for extension in extensions:
        value = extension.value
        if isinstance(value, x509.BasicConstraints) and value.ca:
            raise ValueError("CA certificates are prohibited")
        if isinstance(value, x509.KeyUsage) and (value.key_cert_sign or value.crl_sign):
            raise ValueError("CA key usage is prohibited")


def _validate_requested_extensions(extensions: x509.Extensions) -> None:
    for extension in extensions:
        value = extension.value
        if not isinstance(value, _CSR_EXTENSIONS):
            raise ValueError("Unsupported CSR extension")
        if isinstance(value, x509.ExtendedKeyUsage) and (
            not value or not set(value) <= _TLS_PURPOSES
        ):
            raise ValueError("Unsupported extended key usage")
        if isinstance(value, x509.KeyUsage) and (
            value.content_commitment
            or value.data_encipherment
            or not (value.digital_signature or value.key_encipherment or value.key_agreement)
        ):
            raise ValueError("Unsupported TLS key usage")


def parse_and_validate_csr(csr_b64url: str, expected_domains: list[str]) -> bytes:
    """Verify a DER CSR and restrict requested identities and usages to a TLS leaf."""
    try:
        csr_der = b64url_decode(csr_b64url)
        if base64.urlsafe_b64encode(csr_der).rstrip(b"=").decode("ascii") != csr_b64url:
            raise ValueError("Invalid base64url")
        csr = x509.load_der_x509_csr(csr_der)
        if not csr.is_signature_valid:
            raise ValueError("Invalid signature")
        # A signer could otherwise select a different extension request.
        attributes = [attribute.oid for attribute in csr.attributes]
        if attributes.count(_EXTENSION_REQUEST) != 1 or _MS_EXTENSION_REQUEST in attributes:
            raise ValueError("Invalid extension request")
        _validate_leaf(csr.subject, csr.extensions, expected_domains)
        _validate_requested_extensions(csr.extensions)
    except Exception:
        # Signature, subject and extension decoding can fail lazily after DER loading.
        raise AcmeError("badCSR", "Invalid or unauthorized certificate request") from None
    return csr_der


def validate_leaf_certificate(cert: x509.Certificate, expected_domains: list[str]) -> None:
    """Check signed identities and CA privileges, permitting issuer-added extensions."""
    try:
        _validate_leaf(cert.subject, cert.extensions, expected_domains)
    except Exception:
        raise AcmeError("serverInternal", "CA returned an invalid leaf certificate") from None
