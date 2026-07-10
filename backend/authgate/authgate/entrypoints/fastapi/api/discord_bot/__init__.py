from fastapi import APIRouter, Depends, FastAPI

from authgate.entrypoints.fastapi import pydantic_models

from . import endpoints
from .security import verify_discord_bot_request


def create_app() -> FastAPI:
    router = APIRouter(
        dependencies=[Depends(verify_discord_bot_request)],
        responses={
            401: {
                "description": "Discord bot service authentication failed",
                "model": pydantic_models.HTTPExceptionResponse,
            }
        },
    )
    router.include_router(endpoints.router)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(router)
    return app
