from fastapi import APIRouter, Request, Response

from tikra.core.config import Settings

router = APIRouter()


@router.get('/directory')
async def get_directory(request: Request) -> dict:
    """Return the ACME directory resource (RFC 8555 Section 7.1.1)."""
    settings: Settings = request.app.state.settings

    payload: dict = {
        "newNonce": settings.build_url("/nonce"),
        "newAccount": settings.build_url("/account"),
        "newOrder": settings.build_url("/order"),
    }

    if settings.eab_required:
        payload["meta"] = {
            "externalAccountRequired": True,
        }

    return payload


@router.head("/nonce", status_code=200)
async def head_nonce() -> Response:
    """Issue a fresh Replay-Nonce header via HEAD (RFC 8555 Section 7.2)."""
    return Response(status_code=200)


@router.get("/nonce", status_code=204)
async def get_nonce() -> Response:
    """Issue a fresh Replay-Nonce header via GET (RFC 8555 Section 7.2)."""
    return Response(status_code=204)
