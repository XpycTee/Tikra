import json

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select

from tikra.api.dependencies import VerifiedJwsRequest, verify_new_account_jws
from tikra.core.exceptions import AcmeError
from tikra.core.config import Settings
from tikra.core.security import verify_eab
from tikra.db.models import Account
from tikra.db.session import get_session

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


@router.post("/account")
async def post_account(
    request: Request,
    jws_req: VerifiedJwsRequest = Depends(verify_new_account_jws),
    session: AsyncSession = Depends(get_session),
) -> JSONResponse:
    settings = request.app.state.settings
    payload = jws_req.payload or {}
    thumbprint = jws_req.public_key.thumbprint()

    existing = await session.scalar(
        select(Account).where(Account.jwk_thumbprint == thumbprint)
    )
    if existing is not None:
        return JSONResponse(
            status_code=200,
            headers={"Location": settings.build_url(f"/account/{existing.id}")},
            content={
                "status": existing.status,
                "contact": existing.contact,
                "orders": settings.build_url(f"/account/{existing.id}/orders"),
            },
        )

    if payload.get("onlyReturnExisting"):
        raise AcmeError("accountDoesNotExist", "Account does not exist")

    if settings.eab_required:
        eab_envelope = payload.get("externalAccountBinding")
        if not eab_envelope:
            raise AcmeError("externalAccountRequired", "External Account Binding is required")
        verify_eab(
            eab_envelope=eab_envelope,
            expected_kid=settings.eab_kid,
            hmac_key_b64=settings.eab_hmac_key,
            expected_url=settings.build_url("/account"),
            client_jwk_thumbprint=thumbprint,
        )

    account = Account(
        jwk_thumbprint=thumbprint,
        jwk_json=json.dumps(jws_req.jwk_dict),
        status="valid",
        contact=payload.get("contact", []),
    )
    session.add(account)
    await session.commit()
    await session.refresh(account)

    return JSONResponse(
        status_code=201,
        headers={"Location": settings.build_url(f"/account/{account.id}")},
        content={
            "status": account.status,
            "contact": account.contact,
            "orders": settings.build_url(f"/account/{account.id}/orders"),
        },
    )
