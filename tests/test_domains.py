import pytest

from tikra.core.domains import normalize_dns_identifier


@pytest.mark.parametrize("value", [
    "", "a.", ".a", "a..b", "*.a.", "**.a", "*.*.a", "*", "a*b.test",
    "a@b", "a:b", "a#b", "a/b", "a_b", "a b", "-x", "x-", "\na", "a\x00b",
    "127.0.0.1", "127.1", "0x7f000001", "::1", "*.127.0.0.1", "bücher.test",
    "xn--x.example", "a" * 64 + ".test", ".".join(["a" * 63] * 4),
])
def test_invalid_dns_identifier(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_dns_identifier(value)


def test_dns_identifier_preserves_wildcard_and_valid_alabel() -> None:
    assert normalize_dns_identifier("*.XN--BCHER-KVA.Test") == "*.xn--bcher-kva.test"
    assert normalize_dns_identifier("a" * 63) == "a" * 63
