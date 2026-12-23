import base64
import hashlib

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
