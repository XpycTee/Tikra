from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request, Response
from sqlalchemy.ext.asyncio import async_sessionmaker
from starlette.middleware.base import RequestResponseEndpoint
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from tikra.api.routes import router
from tikra.core.config import Settings
from tikra.core.eab import EabProfileStore
from tikra.core.exceptions import problem_response, register_exception_handlers
from tikra.core.logging import (
    configure_logging,
    log_event,
    request_logging_middleware,
)
from tikra.core.security import NonceManager
from tikra.db.session import create_db_engine, init_db
from tikra.services.mikrotik import DummyCAProvider, RouterOSCAProvider


DEFAULT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
DOCS_CSP = (
    DEFAULT_CSP
    + "; script-src 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; img-src 'self' data: https://fastapi.tiangolo.com; "
    "connect-src 'self'; worker-src blob:"
)


def create_app() -> FastAPI:
    settings = Settings.from_environment()
    configure_logging(settings.log_level, settings.log_levels)
    logger = logging.getLogger("tikra.app")
    engine = create_db_engine(settings.data_dir / "tikra.db")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if settings.base_url.scheme == "http" and not settings.debug:
            log_event(
                logger,
                logging.WARNING,
                "app.insecure_base_url",
                detail=(
                    "TIKRA_BASE_URL uses plain HTTP. RFC 8555 requires HTTPS in "
                    "production (use a reverse proxy with TLS termination or "
                    "enable TIKRA_HTTPS_ENABLED=true)."
                ),
            )
        if settings.skip_validation:
            log_event(
                logger,
                logging.WARNING,
                "app.validation_skipped",
                detail="TIKRA_SKIP_VALIDATION is enabled; domain validation is bypassed.",
            )
        if (
            settings.ca_provider == "routeros"
            and settings.mikrotik_url
            and settings.mikrotik_url.lower().startswith("http://")
        ):
            log_event(
                logger,
                logging.WARNING,
                "app.insecure_mikrotik_url",
                detail=(
                    "TIKRA_MIKROTIK_URL uses plain HTTP. HTTPS is recommended to "
                    "protect RouterOS REST credentials; use plain HTTP only on a "
                    "trusted private or testing network."
                ),
            )
        log_event(
            logger,
            logging.INFO,
            "app.starting",
            ca_provider=settings.ca_provider,
            validation="skipped" if settings.skip_validation else "enabled",
            eab_required=settings.eab_required,
            eab_profiles=len(settings.eab_profiles),
            allowed_domains_count=len(settings.allowed_domains),
            https_enabled=settings.https_enabled,
            https_cert_mode=settings.https_cert_mode or "off",
        )
        await init_db(engine)
        log_event(logger, logging.INFO, "app.ready", ca_provider=settings.ca_provider)
        yield
        await engine.dispose()
        log_event(logger, logging.INFO, "app.stopped", ca_provider=settings.ca_provider)

    app = FastAPI(
        title="Tikra: Lightweight ACME Registration Authority",
        debug=False,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        lifespan=lifespan,
    )
    app.add_middleware(
        ProxyHeadersMiddleware,
        trusted_hosts=list(settings.proxy_trusted_hosts),
    )
    app.state.settings = settings
    app.state.nonce_manager = NonceManager()
    app.state.session_factory = session_factory
    app.state.eab_profile_store = EabProfileStore(
        settings.eab_config_path,
        settings.eab_profiles,
    )
    app.state.eab_profile_store_settings = settings
    if settings.ca_provider == "routeros":
        app.state.ca_provider = RouterOSCAProvider(settings)
    else:
        app.state.ca_provider = DummyCAProvider(settings.certificate_validity_days)

    register_exception_handlers(app)

    @app.middleware("http")
    async def add_response_headers(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        try:
            response = await call_next(request)
        except Exception as exc:
            response = problem_response(exc)
        if "Replay-Nonce" not in response.headers:
            response.headers["Replay-Nonce"] = request.app.state.nonce_manager.generate()
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        docs_html = (
            settings.docs_enabled
            and request.url.path.removeprefix(request.scope.get("root_path", "")) in {
                app.docs_url, app.redoc_url, app.swagger_ui_oauth2_redirect_url
            }
            and response.headers.get("Content-Type", "").startswith("text/html")
        )
        response.headers["Content-Security-Policy"] = DOCS_CSP if docs_html else DEFAULT_CSP
        return response

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        return await request_logging_middleware(request, call_next)

    app.include_router(router)
    return app


app = create_app()
