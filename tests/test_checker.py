import asyncio
import base64
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import ssl
from typing import AsyncIterator

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import httpx2
import pytest

from tikra.core.exceptions import AcmeError
from tikra.services import checker


class _Response:
    def __init__(self, status_code: int, text: str) -> None:
        self.status_code = status_code
        self.text = text


class _HTTPClient:
    def __init__(
        self,
        response: _Response | None = None,
        error: Exception | None = None,
    ) -> None:
        self.response = response
        self.error = error
        self.requested_url: str | None = None

    async def __aenter__(self) -> "_HTTPClient":
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def get(self, url: str) -> _Response:
        self.requested_url = url
        if self.error is not None:
            raise self.error
        assert self.response is not None
        return self.response


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _expected_dns_value(token: str, thumbprint: str) -> str:
    key_authorization = f"{token}.{thumbprint}".encode()
    return _b64url(hashlib.sha256(key_authorization).digest())


def _patch_http_client(
    monkeypatch: pytest.MonkeyPatch,
    client: _HTTPClient,
) -> dict[str, object]:
    options: dict[str, object] = {}

    def client_factory(**kwargs: object) -> _HTTPClient:
        options.update(kwargs)
        return client

    monkeypatch.setattr(checker.httpx2, "AsyncClient", client_factory)
    return options


@pytest.mark.parametrize(
    ("domain", "patterns", "expected"),
    [
        ("any.example.test", (), True),
        ("WWW.Example.Test", ("www.example.test",), True),
        ("www.example.test", ("*.example.test",), True),
        ("example.test", ("*.example.test",), False),
        ("a.b.example.test", ("*.example.test",), False),
        ("*.example.test", ("*.example.test",), True),
        ("*.example.test", ("example.test",), False),
        ("outside.invalid", ("*.example.test",), False),
        ("www.example.test", ("", "  "), False),
    ],
)
def test_is_domain_allowed(
    domain: str,
    patterns: tuple[str, ...],
    expected: bool,
) -> None:
    assert checker.is_domain_allowed(domain, patterns) is expected


@pytest.mark.asyncio
async def test_verify_http01_uses_expected_url_and_accepts_trimmed_key_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _HTTPClient(_Response(200, " token.thumbprint \n"))
    options = _patch_http_client(monkeypatch, client)

    await checker.verify_http01("www.example.test", "token", "thumbprint")

    assert client.requested_url == (
        "http://www.example.test/.well-known/acme-challenge/token"
    )
    assert options == {"timeout": 10.0, "follow_redirects": True}


@pytest.mark.parametrize(
    ("response", "expected_detail"),
    [
        (_Response(404, "token.thumbprint"), "HTTP-01 returned status 404"),
        (_Response(200, "wrong.key-authorization"), "key authorization mismatch"),
    ],
)
@pytest.mark.asyncio
async def test_verify_http01_rejects_unsatisfied_challenge(
    monkeypatch: pytest.MonkeyPatch,
    response: _Response,
    expected_detail: str,
) -> None:
    _patch_http_client(monkeypatch, _HTTPClient(response))

    with pytest.raises(AcmeError) as exc_info:
        await checker.verify_http01("www.example.test", "token", "thumbprint")

    assert exc_info.value.error_type == "incorrectResponse"
    assert expected_detail in exc_info.value.detail


@pytest.mark.asyncio
async def test_verify_http01_translates_connection_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_http_client(
        monkeypatch,
        _HTTPClient(error=httpx2.RequestError("connection refused")),
    )

    with pytest.raises(AcmeError) as exc_info:
        await checker.verify_http01("www.example.test", "token", "thumbprint")

    assert exc_info.value.error_type == "connection"


@pytest.mark.asyncio
async def test_verify_dns01_accepts_chunked_txt_for_wildcard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "test-token"
    thumbprint = "test-thumbprint"
    expected_txt = _expected_dns_value(token, thumbprint)
    observed: dict[str, object] = {}

    class FakeResolver:
        nameservers: list[str]

        def __init__(self) -> None:
            self.nameservers = []

        async def resolve(self, name: str, record_type: str) -> list[object]:
            observed["query"] = (name, record_type)
            observed["nameservers"] = self.nameservers
            return [
                type(
                    "TxtRecord",
                    (),
                    {
                        "strings": (
                            expected_txt[:12].encode(),
                            expected_txt[12:].encode(),
                        )
                    },
                )()
            ]

    monkeypatch.setattr(checker.dns.asyncresolver, "Resolver", FakeResolver)

    await checker.verify_dns01(
        "*.www.example.test",
        token,
        thumbprint,
        resolvers=("192.0.2.53", "2001:db8::53"),
    )

    assert observed == {
        "query": ("_acme-challenge.www.example.test", "TXT"),
        "nameservers": ["192.0.2.53", "2001:db8::53"],
    }


@pytest.mark.asyncio
async def test_verify_dns01_translates_resolver_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailingResolver:
        nameservers: list[str]

        async def resolve(self, name: str, record_type: str) -> list[object]:
            raise RuntimeError("resolver unavailable")

    monkeypatch.setattr(checker.dns.asyncresolver, "Resolver", FailingResolver)

    with pytest.raises(AcmeError) as exc_info:
        await checker.verify_dns01("www.example.test", "token", "thumbprint")

    assert exc_info.value.error_type == "dns"
    assert "_acme-challenge.www.example.test" in exc_info.value.detail


@pytest.mark.asyncio
async def test_verify_dns01_rejects_missing_txt_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class EmptyResolver:
        nameservers: list[str]

        async def resolve(self, name: str, record_type: str) -> list[object]:
            return []

    monkeypatch.setattr(checker.dns.asyncresolver, "Resolver", EmptyResolver)

    with pytest.raises(AcmeError) as exc_info:
        await checker.verify_dns01("www.example.test", "token", "thumbprint")

    assert exc_info.value.error_type == "incorrectResponse"


def _write_tls_alpn_certificate(
    tmp_path: Path,
    *,
    domain: str = "localhost",
    token: str = "tls-token",
    thumbprint: str = "tls-thumbprint",
    include_san: bool = True,
    san_names: list[x509.GeneralName] | None = None,
    include_acme_identifier: bool = True,
    acme_identifier_critical: bool = True,
    acme_identifier_value: bytes | None = None,
) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
    )
    if include_san:
        if san_names is None:
            san_names = [x509.DNSName(domain)]
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_names),
            critical=False,
        )
    if include_acme_identifier:
        if acme_identifier_value is None:
            digest = hashlib.sha256(f"{token}.{thumbprint}".encode()).digest()
            acme_identifier_value = bytes([0x04, len(digest)]) + digest
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("1.3.6.1.5.5.7.1.31"),
                acme_identifier_value,
            ),
            critical=acme_identifier_critical,
        )
    certificate = builder.sign(key, hashes.SHA256())

    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@asynccontextmanager
async def _run_tls_server(
    cert_path: Path,
    key_path: Path,
    alpn_protocols: list[str] | None = None,
) -> AsyncIterator[int]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    if alpn_protocols is not None:
        context.set_alpn_protocols(alpn_protocols)

    async def handle(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_verify_tls_alpn01_accepts_matching_certificate(
    tmp_path: Path,
) -> None:
    token = "tls-token"
    thumbprint = "tls-thumbprint"
    cert_path, key_path = _write_tls_alpn_certificate(
        tmp_path,
        token=token,
        thumbprint=thumbprint,
    )

    async with _run_tls_server(
        cert_path,
        key_path,
        alpn_protocols=["acme-tls/1"],
    ) as port:
        await checker.verify_tls_alpn_01(
            "localhost",
            token,
            thumbprint,
            port=port,
        )


@pytest.mark.parametrize(
    ("certificate_options", "expected_detail"),
    [
        ({"include_san": False}, "subjectAltName"),
        (
            {"san_names": [x509.DNSName("other.test")]},
            "subjectAltName",
        ),
        (
            {
                "san_names": [
                    x509.DNSName("localhost"),
                    x509.DNSName("other.test"),
                ]
            },
            "subjectAltName",
        ),
        ({"include_acme_identifier": False}, "acmeIdentifier"),
        ({"acme_identifier_critical": False}, "not critical"),
        (
            {"acme_identifier_value": b"\x04\x20" + b"\x00" * 32},
            "digest mismatch",
        ),
    ],
)
@pytest.mark.asyncio
async def test_verify_tls_alpn01_rejects_invalid_certificate(
    tmp_path: Path,
    certificate_options: dict[str, object],
    expected_detail: str,
) -> None:
    token = "tls-token"
    thumbprint = "tls-thumbprint"
    cert_path, key_path = _write_tls_alpn_certificate(
        tmp_path,
        token=token,
        thumbprint=thumbprint,
        **certificate_options,
    )

    async with _run_tls_server(
        cert_path,
        key_path,
        alpn_protocols=["acme-tls/1"],
    ) as port:
        with pytest.raises(AcmeError) as exc_info:
            await checker.verify_tls_alpn_01(
                "localhost",
                token,
                thumbprint,
                port=port,
            )

    assert exc_info.value.error_type == "incorrectResponse"
    assert expected_detail in exc_info.value.detail


@pytest.mark.asyncio
async def test_verify_tls_alpn01_rejects_unnegotiated_alpn(tmp_path: Path) -> None:
    cert_path, key_path = _write_tls_alpn_certificate(tmp_path)

    async with _run_tls_server(cert_path, key_path) as port:
        with pytest.raises(AcmeError) as exc_info:
            await checker.verify_tls_alpn_01(
                "localhost",
                "tls-token",
                "tls-thumbprint",
                port=port,
            )

    assert exc_info.value.error_type == "tls"
    assert "ALPN" in exc_info.value.detail


def test_validate_tls_alpn_certificate_accepts_case_insensitive_dns_name(
    tmp_path: Path,
) -> None:
    cert_path, _ = _write_tls_alpn_certificate(
        tmp_path,
        domain="LOCALHOST",
    )
    certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())

    checker._validate_tls_alpn_certificate(
        "localhost.",
        "tls-token",
        "tls-thumbprint",
        certificate.public_bytes(serialization.Encoding.DER),
    )


def test_validate_tls_alpn_certificate_rejects_non_der_acme_identifier(
    tmp_path: Path,
) -> None:
    cert_path, _ = _write_tls_alpn_certificate(
        tmp_path,
        acme_identifier_value=hashlib.sha256(
            b"tls-token.tls-thumbprint"
        ).digest(),
    )
    certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())

    with pytest.raises(AcmeError) as exc_info:
        checker._validate_tls_alpn_certificate(
            "localhost",
            "tls-token",
            "tls-thumbprint",
            certificate.public_bytes(serialization.Encoding.DER),
        )

    assert exc_info.value.error_type == "incorrectResponse"
    assert "digest mismatch" in exc_info.value.detail


@pytest.mark.asyncio
async def test_verify_tls_alpn01_translates_connection_and_handshake_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def refusing_open_connection(
        *args: object,
        **kwargs: object,
    ) -> tuple[object, object]:
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(checker.asyncio, "open_connection", refusing_open_connection)
    with pytest.raises(AcmeError) as connection_error:
        await checker.verify_tls_alpn_01(
            "www.example.test",
            "token",
            "thumbprint",
        )
    assert connection_error.value.error_type == "connection"

    async def failing_open_connection(
        *args: object,
        **kwargs: object,
    ) -> tuple[object, object]:
        raise ssl.SSLError("handshake failed")

    monkeypatch.setattr(checker.asyncio, "open_connection", failing_open_connection)
    with pytest.raises(AcmeError) as handshake_error:
        await checker.verify_tls_alpn_01(
            "www.example.test",
            "token",
            "thumbprint",
        )
    assert handshake_error.value.error_type == "tls"


@pytest.mark.asyncio
async def test_verify_tls_alpn01_translates_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def stalled_open_connection(
        *args: object,
        **kwargs: object,
    ) -> tuple[object, object]:
        await asyncio.Future()
        raise AssertionError("unreachable")

    monkeypatch.setattr(checker, "TLS_ALPN_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(checker.asyncio, "open_connection", stalled_open_connection)

    with pytest.raises(AcmeError) as exc_info:
        await checker.verify_tls_alpn_01(
            "www.example.test",
            "token",
            "thumbprint",
        )

    assert exc_info.value.error_type == "connection"
    assert "connection failed" in exc_info.value.detail
