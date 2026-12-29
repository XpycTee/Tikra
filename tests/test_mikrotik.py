from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import AsyncMock, Mock
from urllib.parse import urlparse

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

from tikra.core.config import Settings
from tikra.services.mikrotik import (
    DummyCAProvider,
    RouterOSCAError,
    RouterOSCAProvider,
    RouterOSCertificateConflictError,
)


def _make_csr(domain: str, *, include_san: bool, cn: str | None = None) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn or domain)])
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
    provider = DummyCAProvider(validity_days=30)

    result = await provider.sign_csr(
        _make_csr("www.example.test", include_san=True),
        "tikra-1-www.example.test",
    )
    chain = result.chain_pem
    assert result.revoked_certificate_names == ()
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
    assert leaf.not_valid_after_utc <= datetime.now(timezone.utc) + timedelta(days=30)
    assert leaf.not_valid_after_utc >= datetime.now(timezone.utc) + timedelta(days=29)


@pytest.mark.asyncio
async def test_dummy_ca_sign_csr_uses_requested_validity_override() -> None:
    provider = DummyCAProvider(validity_days=30)

    result = await provider.sign_csr(
        _make_csr("www.example.test", include_san=True),
        "tikra-2-www.example.test",
        validity_days=12,
    )
    leaf = x509.load_pem_x509_certificate(result.chain_pem.encode())

    lifetime = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    assert timedelta(days=12) < lifetime <= timedelta(days=12, minutes=6)


@pytest.mark.asyncio
async def test_routeros_sign_request_uses_requested_validity_override() -> None:
    provider = RouterOSCAProvider(_routeros_settings())
    captured: dict[str, object] = {}

    async def fake_request(
        client,
        method,
        path,
        *,
        json_body=None,
        params=None,
    ):
        captured.update(method=method, path=path, json_body=json_body)
        return httpx2.Response(200, json=[])

    provider._request = fake_request

    await provider._sign_certificate_request(object(), "test.csr", 12)

    assert captured == {
        "method": "POST",
        "path": "/certificate/sign-certificate-request",
        "json_body": {
            "file-name": "test.csr",
            "ca": "MyRootCA",
            "days-valid": "12",
        },
    }


@pytest.mark.asyncio
async def test_dummy_ca_rejects_csr_without_san() -> None:
    provider = DummyCAProvider()

    with pytest.raises(RouterOSCAError, match="unauthorized leaf"):
        await provider.sign_csr(
            _make_csr("example.test", include_san=False),
            "tikra-1-example.test",
        )
    assert not provider._issued_certificates


def test_routeros_provider_recognizes_new_and_legacy_tikra_certificate_names() -> None:
    assert RouterOSCAProvider._is_tikra_certificate_name(
        "tikra-abcdef123456-www.example.test"
    )
    assert RouterOSCAProvider._is_tikra_certificate_name(
        "tikra-1-www.example.test"
    )
    assert not RouterOSCAProvider._is_tikra_certificate_name(
        "tikra-self-http"
    )
    assert not RouterOSCAProvider._is_tikra_certificate_name("manual-cert")


def _make_routeros_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MyRootCA")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def _issue_leaf(
    csr: x509.CertificateSigningRequest,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_certificate: x509.Certificate,
    *,
    subject: x509.Name | None = None,
    extra_extension: x509.ExtensionType | None = None,
    replace_san: bool = False,
) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject or csr.subject)
        .issuer_name(ca_certificate.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
    )
    for extension in csr.extensions:
        if replace_san and isinstance(extension.value, x509.SubjectAlternativeName):
            continue
        builder = builder.add_extension(extension.value, extension.critical)
    if extra_extension is not None:
        builder = builder.add_extension(extra_extension, critical=True)
    return builder.sign(ca_key, hashes.SHA256())


def _routeros_settings(
    *,
    tls_ca_file: Path | None = None,
    tls_verify: bool = True,
) -> Settings:
    return Settings(
        base_url=urlparse("https://ra.example.test"),
        ca_provider="routeros",
        mikrotik_url="https://router.example.test",
        mikrotik_user="tikra",
        mikrotik_password="test-password",
        mikrotik_signing_ca_name="MyRootCA",
        mikrotik_tls_ca_file=tls_ca_file,
        mikrotik_tls_verify=tls_verify,
        certificate_validity_days=30,
    )


@pytest.mark.asyncio
async def test_routeros_provider_signs_and_returns_certificate_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csr_der = _make_csr("www.example.test", include_san=True)
    ca_key, ca_certificate = _make_routeros_ca()
    files: dict[str, str] = {}
    issued_certificates: dict[str, str] = {}
    renamed_certificates: list[str] = []
    verify_values: list[bool | str] = []
    router_ca_file = tmp_path / "router-ca.pem"
    router_ca_file.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        payload = json.loads(request.content or b"{}")
        assert request.headers["authorization"].startswith("Basic ")
        if request.method == "GET" and request.url.path == "/rest/certificate":
            records = [{".id": "*old"}]
            if issued_certificates:
                records.extend(
                    [{".id": "*a-wrong"}, {".id": "*z-target"}]
                )
            return httpx2.Response(200, json=records)
        if request.method == "PUT" and request.url.path == "/rest/file":
            files[payload["name"]] = payload["contents"]
            return httpx2.Response(201, json={"name": payload["name"]})
        if request.method == "POST" and request.url.path.endswith(
            "/certificate/sign-certificate-request"
        ):
            assert "name" not in payload
            assert payload["days-valid"] == "30"
            csr = x509.load_pem_x509_csr(files[payload["file-name"]].encode("ascii"))
            target_leaf = _issue_leaf(csr, ca_key, ca_certificate)
            wrong_subject = x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, "other.example.test")]
            )
            wrong_leaf = _issue_leaf(
                csr,
                ca_key,
                ca_certificate,
                subject=wrong_subject,
            )
            issued_certificates["*a-wrong"] = wrong_leaf.public_bytes(
                serialization.Encoding.PEM
            ).decode("ascii")
            issued_certificates["*z-target"] = target_leaf.public_bytes(
                serialization.Encoding.PEM
            ).decode("ascii")
            return httpx2.Response(200, json=[])
        if request.method == "PATCH" and request.url.path == (
            "/rest/certificate/*z-target"
        ):
            assert payload["name"] == "tikra-abcdef123456-www.example.test"
            renamed_certificates.append(payload["name"])
            return httpx2.Response(
                200,
                json={".id": "*z-target", "name": payload["name"]},
            )
        if request.method == "POST" and request.url.path.endswith(
            "/certificate/export-certificate"
        ):
            if payload["numbers"] == "MyRootCA":
                contents = ca_certificate.public_bytes(
                    serialization.Encoding.PEM
                ).decode("ascii") + (" " * 40_000)
            else:
                assert payload["numbers"] in {"*a-wrong", "*z-target"}
                contents = issued_certificates[payload["numbers"]]
            files[f"{payload['file-name']}.crt"] = contents
            return httpx2.Response(200, json=[])
        if request.method == "POST" and request.url.path == "/rest/file/read":
            filename = payload["file"]
            contents = files[filename]
            offset = int(payload["offset"])
            chunk_size = int(payload["chunk-size"])
            chunk = contents.encode("ascii")[offset : offset + chunk_size]
            return httpx2.Response(
                200,
                json=[{"data": chunk.decode("ascii")}],
            )
        if request.method == "DELETE":
            filename = request.url.path.rsplit("/", 1)[-1]
            files.pop(filename, None)
            return httpx2.Response(204)
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient

    def client_factory(**kwargs):
        verify_values.append(kwargs["verify"])
        return original_client(transport=transport, **kwargs)

    monkeypatch.setattr("tikra.services.mikrotik.httpx2.AsyncClient", client_factory)
    provider = RouterOSCAProvider(_routeros_settings(tls_ca_file=router_ca_file))

    result = await provider.sign_csr(csr_der, "tikra-abcdef123456-www.example.test")
    chain = result.chain_pem

    assert result.revoked_certificate_names == ()
    chain_certificates = [
        x509.load_pem_x509_certificate(block + b"-----END CERTIFICATE-----")
        for block in chain.encode("ascii").split(b"-----END CERTIFICATE-----")
        if b"-----BEGIN CERTIFICATE-----" in block
    ]
    assert len(chain_certificates) == 2
    assert chain_certificates[0].issuer == chain_certificates[1].subject
    assert renamed_certificates == ["tikra-abcdef123456-www.example.test"]
    assert not files
    assert verify_values == [str(router_ca_file), str(router_ca_file)]


@pytest.mark.asyncio
async def test_routeros_provider_can_disable_tls_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verify_values: list[bool | str] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(204)

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient

    def client_factory(**kwargs):
        verify_values.append(kwargs["verify"])
        return original_client(transport=transport, **kwargs)

    monkeypatch.setattr("tikra.services.mikrotik.httpx2.AsyncClient", client_factory)
    provider = RouterOSCAProvider(_routeros_settings(tls_verify=False))

    errors = await provider._cleanup_files(("tikra-test.csr",))

    assert errors == []
    assert verify_values == [False]


@pytest.mark.asyncio
async def test_routeros_provider_revokes_only_the_exact_order_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    revoked_numbers: list[str] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        if request.method == "GET" and request.url.path == "/rest/certificate":
            assert request.url.params[".proplist"] == ".id,name"
            return httpx2.Response(
                200,
                json=[
                    {".id": "*abcdef123456", "name": "tikra-abcdef123456-www.example.test"},
                    {".id": "*abcdef1234560", "name": "tikra-abcdef1234560-www.example.test"},
                    {".id": "*abcdef12345", "name": "tikra-abcdef12345-www.example.test"},
                ],
            )
        if (
            request.method == "POST"
            and request.url.path == "/rest/certificate/issued-revoke"
        ):
            payload = json.loads(request.content)
            revoked_numbers.append(payload["numbers"])
            return httpx2.Response(200, json=[])
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient
    monkeypatch.setattr(
        "tikra.services.mikrotik.httpx2.AsyncClient",
        lambda **kwargs: original_client(transport=transport, **kwargs),
    )
    provider = RouterOSCAProvider(_routeros_settings())

    await provider.revoke_certificate("tikra-abcdef123456-")

    assert revoked_numbers == ["*abcdef123456"]


@pytest.mark.asyncio
async def test_routeros_provider_surfaces_signing_errors_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files: dict[str, str] = {}

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        if request.method == "GET":
            return httpx2.Response(200, json=[])
        if request.method == "PUT":
            payload = json.loads(request.content)
            files[payload["name"]] = payload["contents"]
            return httpx2.Response(201, json={})
        if request.method == "POST":
            return httpx2.Response(
                400,
                json={"error": 400, "message": "signing failed"},
            )
        if request.method == "DELETE":
            files.pop(request.url.path.rsplit("/", 1)[-1], None)
            return httpx2.Response(204)
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient
    monkeypatch.setattr(
        "tikra.services.mikrotik.httpx2.AsyncClient",
        lambda **kwargs: original_client(transport=transport, **kwargs),
    )
    provider = RouterOSCAProvider(_routeros_settings())

    with pytest.raises(RouterOSCAError, match="signing failed"):
        await provider.sign_csr(
            _make_csr("www.example.test", include_san=True),
            "tikra-1-www.example.test",
        )

    assert not files


@pytest.mark.asyncio
async def test_routeros_provider_health_check_succeeds_and_reports_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[tuple[str, str]] = []
    failure = httpx2.ConnectError("connection refused")

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        requests.append((request.method, request.url.path))
        assert request.headers["authorization"].startswith("Basic ")
        raise failure

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient
    monkeypatch.setattr(
        "tikra.services.mikrotik.httpx2.AsyncClient",
        lambda **kwargs: original_client(transport=transport, **kwargs),
    )
    provider = RouterOSCAProvider(_routeros_settings())

    healthy, output = await provider.check_health()

    assert healthy is False
    assert output == "connection refused"
    assert requests == [("GET", "/rest/system/resource")]


@pytest.mark.asyncio
async def test_routeros_provider_health_check_handles_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(401, text="unauthorized")

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient
    monkeypatch.setattr(
        "tikra.services.mikrotik.httpx2.AsyncClient",
        lambda **kwargs: original_client(transport=transport, **kwargs),
    )
    provider = RouterOSCAProvider(_routeros_settings())

    healthy, output = await provider.check_health()

    assert healthy is False
    assert output == "HTTP 401"


@pytest.mark.asyncio
async def test_routeros_provider_health_check_passes_on_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"version": "7.16"})

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient
    monkeypatch.setattr(
        "tikra.services.mikrotik.httpx2.AsyncClient",
        lambda **kwargs: original_client(transport=transport, **kwargs),
    )
    provider = RouterOSCAProvider(_routeros_settings())

    assert await provider.check_health() == (True, None)


@pytest.mark.asyncio
async def test_routeros_provider_rejects_oversized_csr() -> None:
    provider = RouterOSCAProvider(_routeros_settings())
    provider._MAX_CSR_FILE_SIZE = 1

    with pytest.raises(RouterOSCAError, match="exceeds RouterOS"):
        await provider.sign_csr(
            _make_csr("www.example.test", include_san=True),
            "tikra-1-www.example.test",
        )


def _install_conflicting_routeros_mock(
    monkeypatch: pytest.MonkeyPatch,
    *,
    certificate_records: list[dict[str, str]],
    duplicate_failures: int,
    revoke_error_ids: set[str] | None = None,
    failure: str | None = None,
) -> tuple[RouterOSCAProvider, dict[str, object]]:
    ca_key, ca_certificate = _make_routeros_ca()
    files: dict[str, str] = {}
    issued_certificates: dict[str, str] = {}
    revoked_numbers: list[str] = []
    deleted_certificates: list[str] = []
    sign_attempts: list[str] = []
    state: dict[str, object] = {
        "revoked_numbers": revoked_numbers,
        "deleted_certificates": deleted_certificates,
        "sign_attempts": sign_attempts,
        "files": files,
        "renamed": False,
    }

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        payload = json.loads(request.content or b"{}")
        path = request.url.path
        if request.method == "GET" and path == "/rest/certificate":
            proplist = request.url.params.get(".proplist")
            if proplist == ".id":
                records = [{".id": record[".id"]} for record in certificate_records]
                records.extend({".id": cid} for cid in issued_certificates)
                return httpx2.Response(200, json=records)
            if proplist == ".id,name,common-name":
                return httpx2.Response(200, json=certificate_records)
            raise AssertionError(f"Unexpected certificate list query: {proplist}")
        if request.method == "PUT" and path == "/rest/file":
            files[payload["name"]] = payload["contents"]
            return httpx2.Response(201, json={"name": payload["name"]})
        if request.method == "POST" and path.endswith(
            "/certificate/sign-certificate-request"
        ):
            sign_attempts.append(payload["file-name"])
            if len(sign_attempts) <= duplicate_failures:
                return httpx2.Response(
                    400,
                    json={
                        "detail": (
                            "failure: a valid certificate with the same common "
                            "name already exists!"
                        ),
                        "error": 400,
                        "message": "Bad Request",
                    },
                )
            csr = x509.load_pem_x509_csr(files[payload["file-name"]].encode("ascii"))
            extension = None
            signing_key = ca_key
            if failure == "ca":
                extension = x509.BasicConstraints(ca=True, path_length=None)
            elif failure == "key_usage":
                extension = x509.KeyUsage(
                    True, False, False, False, False, True, False, None, None
                )
            elif failure == "san":
                extension = x509.SubjectAlternativeName([x509.DNSName("other.test")])
            elif failure == "issuer":
                signing_key, _ = _make_routeros_ca()
            elif failure == "key":
                csr = x509.load_der_x509_csr(_make_csr("www.example.test", include_san=True))
            leaf = _issue_leaf(
                csr, signing_key, ca_certificate,
                extra_extension=extension, replace_san=failure == "san",
            )
            cid = f"*issued-{len(issued_certificates) + 1}"
            issued_certificates[cid] = leaf.public_bytes(
                serialization.Encoding.PEM
            ).decode("ascii")
            if failure == "ambiguous":
                issued_certificates["*second"] = issued_certificates[cid]
            return httpx2.Response(200, json=[])
        if request.method == "POST" and path.endswith("/certificate/issued-revoke"):
            number = payload["numbers"]
            if revoke_error_ids and number in revoke_error_ids:
                return httpx2.Response(
                    400,
                    json={"detail": "failure: certificate already revoked"},
                )
            revoked_numbers.append(number)
            return httpx2.Response(200, json=[])
        if request.method == "PATCH" and path.startswith("/rest/certificate/"):
            state["renamed"] = True
            if failure == "rename":
                return httpx2.Response(400, text="sensitive detail")
            cid = path.rsplit("/", 1)[-1]
            return httpx2.Response(200, json={".id": cid, "name": payload["name"]})
        if request.method == "DELETE" and path.startswith("/rest/certificate/"):
            deleted_certificates.append(path.rsplit("/", 1)[-1])
            return httpx2.Response(204)
        if request.method == "POST" and path.endswith(
            "/certificate/export-certificate"
        ):
            if failure == "export" and payload["numbers"] != "MyRootCA":
                return httpx2.Response(400, text="sensitive detail")
            if payload["numbers"] == "MyRootCA":
                contents = ca_certificate.public_bytes(
                    serialization.Encoding.PEM
                ).decode("ascii")
            else:
                contents = issued_certificates[payload["numbers"]]
            files[f"{payload['file-name']}.crt"] = contents
            return httpx2.Response(200, json=[])
        if request.method == "POST" and path == "/rest/file/read":
            contents = files[payload["file"]]
            offset = int(payload["offset"])
            chunk_size = int(payload["chunk-size"])
            chunk = contents.encode("ascii")[offset : offset + chunk_size]
            return httpx2.Response(200, json=[{"data": chunk.decode("ascii")}])
        if request.method == "DELETE" and path.startswith("/rest/file/"):
            files.pop(path.rsplit("/", 1)[-1], None)
            if failure == "cleanup":
                return httpx2.Response(400, text="sensitive detail")
            return httpx2.Response(204)
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx2.MockTransport(handle_request)
    original_client = httpx2.AsyncClient
    monkeypatch.setattr(
        "tikra.services.mikrotik.httpx2.AsyncClient",
        lambda **kwargs: original_client(transport=transport, **kwargs),
    )
    return RouterOSCAProvider(_routeros_settings()), state


@pytest.mark.parametrize(
    "failure,revoked,alert",
    [
        ("ca", True, False),
        ("key_usage", True, False),
        ("san", True, False),
        ("cn", True, False),
        ("rename", True, False),
        ("cleanup", True, False),
        ("issuer", False, True),
        ("key", False, True),
        ("ambiguous", False, True),
        ("export", False, True),
        ("ca", False, True),
    ],
)
async def test_failed_issuance_recovery(
    monkeypatch: pytest.MonkeyPatch, failure: str, revoked: bool, alert: bool
) -> None:
    events = Mock()
    monkeypatch.setattr("tikra.services.mikrotik.log_event", events)
    monkeypatch.setattr("tikra.services.mikrotik.asyncio.sleep", AsyncMock())
    provider, state = _install_conflicting_routeros_mock(
        monkeypatch,
        certificate_records=[{".id": "*old", "name": "tikra-1-www.example.test"}],
        duplicate_failures=0,
        revoke_error_ids={"*issued-1"} if failure == "ca" and alert else None,
        failure=failure,
    )
    with pytest.raises(RouterOSCAError):
        await provider.sign_csr(
            _make_csr(
                "www.example.test", include_san=True,
                cn="other.test" if failure == "cn" else None,
            ),
            "tikra-1-www.example.test",
        )
    assert state["revoked_numbers"] == (["*issued-1"] if revoked else [])
    assert state["deleted_certificates"] == []
    assert state["renamed"] == (failure in {"rename", "cleanup"})
    assert state["files"] == {}
    alerts = [
        call for call in events.call_args_list
        if call.args[2] == "ca.certificate.reconciliation_required"
    ]
    assert len(alerts) == int(alert)
    if alert:
        assert set(alerts[0].kwargs) == {"issuance_id", "reason"}
        assert alerts[0].kwargs["reason"] in {"unattributed", "revocation_failed"}
        assert "sensitive detail" not in str(alerts)
        assert "www.example.test" not in str(alerts)


@pytest.mark.asyncio
async def test_routeros_provider_revokes_conflicting_tikra_certificate_and_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, state = _install_conflicting_routeros_mock(
        monkeypatch,
        certificate_records=[
            {
                ".id": "*old",
                "name": "tikra-abcdef123456-www.example.test",
                "common-name": "www.example.test",
            },
            {
                ".id": "*legacy",
                "name": "tikra-1-new.example.test",
                "common-name": "new.example.test",
            },
            {
                ".id": "*foreign",
                "name": "manual-cert",
                "common-name": "www.example.test",
            },
            {
                ".id": "*acme",
                "name": "tikra-self-http",
                "common-name": "www.example.test",
            },
            {
                ".id": "*other",
                "name": "tikra-2-other.example.test",
                "common-name": "other.example.test",
            },
        ],
        duplicate_failures=1,
    )

    result = await provider.sign_csr(
        _make_csr("www.example.test", include_san=True),
        "tikra-fedcba654321-www.example.test",
    )

    assert result.revoked_certificate_names == (
        "tikra-abcdef123456-www.example.test",
    )
    assert state["revoked_numbers"] == ["*old"]
    assert state["deleted_certificates"] == []
    assert len(state["sign_attempts"]) == 2
    assert state["files"] == {}
    leaf = x509.load_pem_x509_certificate(result.chain_pem.encode("ascii"))
    assert leaf.subject == x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "www.example.test")]
    )


@pytest.mark.asyncio
async def test_routeros_provider_reports_conflict_without_tikra_certificates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, state = _install_conflicting_routeros_mock(
        monkeypatch,
        certificate_records=[
            {
                ".id": "*foreign",
                "name": "manual-cert",
                "common-name": "www.example.test",
            },
            {
                ".id": "*acme",
                "name": "tikra-self-http",
                "common-name": "www.example.test",
            },
        ],
        duplicate_failures=1,
    )

    with pytest.raises(
        RouterOSCertificateConflictError,
        match="www.example.test",
    ) as error:
        await provider.sign_csr(
            _make_csr("www.example.test", include_san=True),
            "tikra-2-www.example.test",
        )

    assert error.value.common_name == "www.example.test"
    assert error.value.certificate_names == ("manual-cert", "tikra-self-http")
    assert state["revoked_numbers"] == []
    assert state["deleted_certificates"] == []
    assert len(state["sign_attempts"]) == 1
    assert state["files"] == {}


@pytest.mark.asyncio
async def test_routeros_provider_conflict_persists_after_revoking_tikra_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, state = _install_conflicting_routeros_mock(
        monkeypatch,
        certificate_records=[
            {
                ".id": "*old",
                "name": "tikra-1-www.example.test",
                "common-name": "www.example.test",
            },
        ],
        duplicate_failures=2,
    )

    with pytest.raises(RouterOSCertificateConflictError):
        await provider.sign_csr(
            _make_csr("www.example.test", include_san=True),
            "tikra-2-www.example.test",
        )

    assert state["revoked_numbers"] == ["*old"]
    assert state["deleted_certificates"] == []
    assert len(state["sign_attempts"]) == 2
    assert state["files"] == {}


@pytest.mark.asyncio
async def test_routeros_provider_ignores_revocation_of_already_revoked_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, state = _install_conflicting_routeros_mock(
        monkeypatch,
        certificate_records=[
            {
                ".id": "*already",
                "name": "tikra-1-www.example.test",
                "common-name": "www.example.test",
            },
            {
                ".id": "*valid",
                "name": "tikra-2-www.example.test",
                "common-name": "www.example.test",
            },
        ],
        duplicate_failures=1,
        revoke_error_ids={"*already"},
    )

    result = await provider.sign_csr(
        _make_csr("www.example.test", include_san=True),
        "tikra-3-www.example.test",
    )

    assert result.revoked_certificate_names == ("tikra-2-www.example.test",)
    assert state["revoked_numbers"] == ["*valid"]
    assert len(state["sign_attempts"]) == 2
    assert state["files"] == {}
