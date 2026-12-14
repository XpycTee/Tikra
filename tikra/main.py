from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from sqlalchemy.ext.asyncio import async_sessionmaker
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from tikra.api.routes import router 
from tikra.core.config import Settings
from tikra.core.exceptions import register_exception_handlers
from tikra.core.security import NonceManager
from tikra.db.session import create_db_engine, init_db
from tikra.services.mikrotik import DummyCAProvider, RouterOSCAProvider


def create_app() -> FastAPI:
    settings = Settings.from_environment()
    engine = create_db_engine(settings.data_dir / "tikra.db")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if settings.base_url.scheme == "http" and not settings.debug:
            logging.getLogger(__name__).warning(
                "TIKRA_BASE_URL uses plain HTTP. RFC 8555 requires HTTPS in "
                "production (use a reverse proxy with TLS termination)."
            )
        await init_db(engine)
        yield
        await engine.dispose()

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

    app.include_router(router)
    return app


app = create_app()
