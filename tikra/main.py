import logging

from fastapi import FastAPI

from tikra.api.routes import router 
from tikra.core.config import Settings


def create_app() -> FastAPI:
    settings = Settings.from_environment()

    app = FastAPI(title="Tikra: Lightweight ACME Registration Authority", debug=False)
    app.state.settings = settings

    app.include_router(router)

    return app


app = create_app()
