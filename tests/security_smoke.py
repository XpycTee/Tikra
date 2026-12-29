import base64
import json
from pathlib import Path
import sys
from urllib.parse import urlparse

import httpx
from joserfc import jws
from joserfc.jwk import ECKey, generate_key

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tikra.core.security import ACME_JWS_REGISTRY


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _signed_request(base_url: str, path: str, key: ECKey, payload: bytes) -> dict:
    return jws.serialize_json(
        {
            "protected": {
                "alg": "ES256",
                "jwk": key.as_dict(private=False),
                "url": base_url.rstrip("/") + path,
                "nonce": "invalid-smoke-test-nonce",
            }
        },
        payload,
        key,
        algorithms=["ES256"],
        registry=ACME_JWS_REGISTRY,
    )


def main(base_url: str) -> None:
    with httpx.Client(base_url=base_url, timeout=5) as client:
        livez = client.get("/livez")
        assert livez.status_code == 200, livez.text
        assert livez.headers.get("cache-control") == "no-store"
        assert livez.headers.get("replay-nonce")

        readyz = client.get("/readyz")
        assert readyz.status_code == 200, readyz.text

        directory_response = client.get("/directory")
        assert directory_response.status_code == 200, directory_response.text
        directory = directory_response.json()
        for field in ("newNonce", "newAccount", "newOrder", "keyChange", "revokeCert"):
            assert field in directory, directory
            assert urlparse(directory[field]).netloc == urlparse(base_url).netloc

        nonce = client.get("/new-nonce")
        assert nonce.status_code == 204, nonce.text
        assert nonce.headers.get("replay-nonce")

        key = generate_key("EC", "P-256", private=True)
        response = client.post(
            "/new-acct",
            json=_signed_request(
                base_url,
                "/new-acct",
                key,
                json.dumps({"contact": []}).encode(),
            ),
            headers={"Content-Type": "application/jose+json"},
        )
        assert response.status_code == 400, response.text
        assert response.json()["type"].endswith(":badNonce"), response.text

        for path in ("/docs", "/redoc", "/openapi.json"):
            missing = client.get(path)
            assert missing.status_code == 404
            assert missing.headers["content-type"] == "application/problem+json"
            assert missing.json()["type"].endswith(":malformed")
            assert missing.headers["replay-nonce"]
        for result in (directory_response, response, missing):
            assert result.headers["cache-control"] == "no-store"
            assert result.headers["x-frame-options"] == "DENY"
            assert result.headers["x-content-type-options"] == "nosniff"
            assert result.headers["referrer-policy"] == "no-referrer"
            assert "frame-ancestors 'none'" in result.headers["content-security-policy"]


if __name__ == "__main__":
    main(sys.argv[1])
