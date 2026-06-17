from fastapi import APIRouter, FastAPI
from authgate.entrypoints.fastapi import pydantic_models
from . import dependencies, endpoints, file_endpoints


def create_app():
    router = APIRouter(
        dependencies=[
            dependencies.AuthenticateAdminApiKey,
        ],
        responses={
            401: {
                "description": "Authorization Error",
                "model": pydantic_models.HTTPExceptionResponse,
            }
        },
    )
    router.include_router(endpoints.router)
    router.include_router(file_endpoints.router)

    app = FastAPI()
    app.include_router(router)

    return app
