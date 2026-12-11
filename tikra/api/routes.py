from fastapi import APIRouter, Request

from tikra.core.config import Settings

router = APIRouter()


@router.get('/directory')
async def get_directory(request: Request) -> dict:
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
