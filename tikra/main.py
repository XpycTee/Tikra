import logging

from fastapi import FastAPI, Request

from tikra.api.routes import router 
from tikra.core.config import Settings
from tikra.core.security import NonceManager


def create_app() -> FastAPI:
    app = FastAPI(title="Tikra: Lightweight ACME Registration Authority", debug=False)
    app.state.settings = Settings.from_environment()
    app.state.nonce_manager = NonceManager()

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
