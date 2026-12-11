from datetime import datetime, timedelta, timezone
from typing import Protocol

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

class CAProvider(Protocol):
    async def sign_csr(self, csr_der: bytes) -> str:
        """Sign a DER-encoded CSR and return a PEM certificate chain."""
        ...

class DummyCAProvider:
    """In-memory test CA provider for end-to-end ACME verification without RouterOS."""

    def __init__(self) -> None:
        self._ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Tikra Dummy Test CA")])
        now = datetime.now(timezone.utc)
        self._ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(self._ca_key, hashes.SHA256())
        )

    async def sign_csr(self, csr_der: bytes) -> str:
        csr = x509.load_der_x509_csr(csr_der)
        now = datetime.now(timezone.utc)

        builder = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=90))
        )

        try:
            san = csr.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            builder = builder.add_extension(san.value, critical=False)
        except x509.ExtensionNotFound:
            pass

        leaf_cert = builder.sign(self._ca_key, hashes.SHA256())

        leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        ca_pem = self._ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        return f"{leaf_pem}{ca_pem}"
