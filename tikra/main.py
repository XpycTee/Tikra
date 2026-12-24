from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from sqlalchemy.ext.asyncio import async_sessionmaker
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from tikra.api.routes import router 
from tikra.core.config import Settings
from tikra.core.eab import EabProfileStore
from tikra.core.exceptions import register_exception_handlers
from tikra.core.logging import (
    configure_logging,
    log_event,
    request_logging_middleware,
)
from tikra.core.security import NonceManager
from tikra.db.session import create_db_engine, init_db
from tikra.services.mikrotik import DummyCAProvider, RouterOSCAProvider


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
    async def add_acme_nonce_header(request: Request, call_next):
        response = await call_next(request)
        if "Replay-Nonce" not in response.headers:
            response.headers["Replay-Nonce"] = request.app.state.nonce_manager.generate()
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        return await request_logging_middleware(request, call_next)

    app.include_router(router)
    return app


app = create_app()
