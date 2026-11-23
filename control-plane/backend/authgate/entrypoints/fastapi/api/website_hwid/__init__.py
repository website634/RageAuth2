from fastapi import APIRouter, FastAPI

from authgate.entrypoints.fastapi import pydantic_models

from . import dependencies, endpoints


def create_app():
    router = APIRouter(
        dependencies=[dependencies.AuthenticateWebsiteHwidRequest],
        responses={
            401: {
                "description": "Invalid website API credential",
                "model": pydantic_models.HTTPExceptionResponse,
            },
            429: {
                "description": "Website API or per-license reset limit reached",
                "model": pydantic_models.HTTPExceptionResponse,
            },
        },
    )
    router.include_router(endpoints.router)

    app = FastAPI(
        title="RageAuth Website HWID Reset API",
        version="1.0.0",
        description=(
            "Server-to-server API that resets only the machine HWID while "
            "preserving the GPU HWID binding."
        ),
    )
    app.include_router(router)
    return app
