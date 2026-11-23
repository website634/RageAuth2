from fastapi import FastAPI

from . import endpoints
from .integration_auth import ResellerIntegrationMiddleware


def create_app():
    app = FastAPI()
    app.include_router(endpoints.router)
    app.add_middleware(ResellerIntegrationMiddleware)
    return app
