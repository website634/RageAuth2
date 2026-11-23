from fastapi import APIRouter, FastAPI
from authgate.entrypoints.fastapi import pydantic_models
from authgate import config
from authgate.entrypoints.fastapi.api.integration.middleware.response_signing import (
    create_response_signing_middleware,
)
from authgate.service_layer.executor import Executor
from . import (
    dependencies,
    endpoints,
    file_endpoints,
    license_gate_endpoints,
    license_management_endpoints,
    reseller_endpoints,
    reseller_integration_endpoints,
)


def create_app(executor: Executor | None = None):
    router = APIRouter(
        dependencies=[
            dependencies.AuthenticateAdminApiKey,
            dependencies.VerifyV2AdminRequestSignature,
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
    router.include_router(license_gate_endpoints.router)
    router.include_router(license_management_endpoints.router)
    router.include_router(reseller_endpoints.router)
    router.include_router(reseller_integration_endpoints.router)

    app = FastAPI()
    app.include_router(router)
    if config.V2_CONTROL_PLANE_ENABLED:
        if executor is None:
            raise RuntimeError(
                "V2 Admin API response signing requires an Executor"
            )
        app.add_middleware(create_response_signing_middleware(executor))

    return app
