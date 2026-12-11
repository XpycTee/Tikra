from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from tikra.core.exceptions import AcmeError
from tikra.core.security import b64url_decode

def parse_and_validate_csr(csr_b64url: str, expected_domains: list[str]) -> bytes:
    """Decode DER CSR, verify its signature, and ensure SANs match the order identifiers."""
    try:
        csr_der = b64url_decode(csr_b64url)
        csr = x509.load_der_x509_csr(csr_der)
    except Exception as exc:
        raise AcmeError("badCSR", f"Failed to parse DER CSR: {exc}") from exc

    if not csr.is_signature_valid:
        raise AcmeError("badCSR", "CSR signature is invalid")

    csr_domains: set[str] = set()
    try:
        san_ext = csr.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for name in san_ext.value.get_values_for_type(x509.DNSName):
            csr_domains.add(name.lower())
    except x509.ExtensionNotFound:
        for attr in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            csr_domains.add(str(attr.value).lower())

    expected_set = {d.lower() for d in expected_domains}
    if not csr_domains or csr_domains != expected_set:
        raise AcmeError(
            "badCSR",
            f"CSR domains {sorted(csr_domains)} do not match order identifiers {sorted(expected_set)}",
        )

    return csr_der
