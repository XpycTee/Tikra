import logging
from http import HTTPStatus

from fastapi import FastAPI, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from tikra.core.logging import log_event

logger = logging.getLogger("tikra.http")

# Маппинг стандартных типов ошибок RFC 8555 на HTTP-статусы
ACME_ERROR_STATUS_CODES: dict[str, int] = {
    "accountDoesNotExist": 400,
    "alreadyRevoked": 400,
    "badCSR": 400,
    "badNonce": 400,
    "badPublicKey": 400,
    "badRevocationReason": 400,
    "badSignatureAlgorithm": 400,
    "caa": 403,
    "compound": 400,
    "connection": 400,
    "dns": 400,
    "externalAccountRequired": 403,
    "incorrectResponse": 400,
    "invalidContact": 400,
    "malformed": 400,
    "orderNotReady": 403,
    "rateLimited": 429,
    "rejectedIdentifier": 400,
    "serverInternal": 500,
    "tls": 400,
    "unauthorized": 403,
    "unsupportedContact": 400,
    "unsupportedIdentifier": 400,
    "userActionRequired": 403,
}


class AcmeError(Exception):
    def __init__(
        self,
        error_type: str,
        detail: str,
        status_code: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.error_type = error_type
        self.detail = detail
        self.status_code = status_code or ACME_ERROR_STATUS_CODES.get(error_type, 400)
        self.headers = headers or {}
        super().__init__(detail)


def problem_response(exc: Exception) -> JSONResponse:
    exception_class = type(exc).__name__
    if not isinstance(exc, AcmeError) or exc.status_code == 500:
        exc = AcmeError(
            "serverInternal",
            "Internal server error",
            headers=exc.headers if isinstance(exc, AcmeError) else None,
        )
    log_event(
        logger,
        logging.ERROR if exc.status_code >= 500 else logging.INFO,
        "http.acme_error",
        error_type=exc.error_type,
        exception_class=exception_class,
        status=exc.status_code,
    )
    return JSONResponse(
        status_code=exc.status_code,
        media_type="application/problem+json",
        headers=exc.headers,
        content={
            "type": f"urn:ietf:params:acme:error:{exc.error_type}",
            "detail": exc.detail,
        },
    )


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AcmeError)
    async def acme_error_handler(request: Request, exc: AcmeError) -> JSONResponse:
        return problem_response(exc)

    @app.exception_handler(HTTPException)
    async def routing_error_handler(request: Request, exc: HTTPException) -> Response:
        if exc.status_code not in {404, 405, 500}:
            return await http_exception_handler(request, exc)
        return problem_response(
            AcmeError(
                "malformed",
                HTTPStatus(exc.status_code).phrase,
                status_code=exc.status_code,
                headers=dict(exc.headers or {}),
            ),
        )
