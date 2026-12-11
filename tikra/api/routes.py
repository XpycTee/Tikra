from fastapi import APIRouter, Request

from tikra.core.config import Settings

router = APIRouter()


@router.get('/directory')
async def get_directory(request: Request):
    settings: Settings = request.app.state.settings

    return {
        "newNonce": settings.base_url.geturl(),
        "newAccount": settings.base_url.geturl(),
        "newOrder": settings.base_url.geturl(),
    }
