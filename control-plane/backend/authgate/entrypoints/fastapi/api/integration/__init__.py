from fastapi import APIRouter, FastAPI
from starlette.exceptions import HTTPException as StarletteHTTPException
from authgate.entrypoints.fastapi import pydantic_models
from authgate.service_layer.executor import Executor
from . import dependencies, endpoints, errors
from .openapi import custom_openapi


def create_app(executor: Executor, enable_response_signing_middleware: bool):
    router = APIRouter(
        dependencies=[
            dependencies.IdentifyApplication,
            dependencies.VerifyRequestSignature,
            dependencies.AuthenticateApplication,
        ],
        responses={
            401: {
                "description": "Authorization Error",
                "model": pydantic_models.HTTPExceptionResponse,
            }
        },
    )
    router.include_router(endpoints.router)

    app = FastAPI()

    if enable_response_signing_middleware:
        from . import middleware

        app.add_middleware(middleware.create_response_signing_middleware(executor))

    app.include_router(router)

    app.openapi = custom_openapi(app)

    app.add_exception_handler(StarletteHTTPException, errors.http_exception_handler)
    return app
