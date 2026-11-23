from typing import Callable
from fastapi import APIRouter, Depends, FastAPI
from authgate.entrypoints.fastapi import pydantic_models
from . import endpoints
from .dependencies import auth


def create_app(auth_dependency: Callable):
    router = APIRouter(
        dependencies=[Depends(auth_dependency)],
        responses={
            401: {
                "description": "Authorization Error",
                "model": pydantic_models.HTTPExceptionResponse,
            }
        },
    )
    router.include_router(endpoints.application.router, prefix="/applications")
    router.include_router(endpoints.license.router, prefix="/applications")
    router.include_router(endpoints.variable.router, prefix="/applications")
    router.include_router(endpoints.user.router, prefix="/applications")
    router.include_router(endpoints.file.router, prefix="/applications")
    router.include_router(endpoints.ban.router, prefix="/applications")
    router.include_router(endpoints.license_type.router, prefix="/applications")
    router.include_router(endpoints.reseller.router, prefix="/applications")
    router.include_router(endpoints.analytics.router, prefix="/applications")
    router.include_router(endpoints.platform.router, prefix="/applications")
    router.include_router(endpoints.v2_control.router, prefix="/applications")
    router.include_router(endpoints.discord_bot.router, prefix="/discord-bot")
    router.include_router(endpoints.monitoring.router, prefix="/monitoring")
    router.include_router(endpoints.admin_settings.router, prefix="/admin_settings")
    router.include_router(endpoints.onboarding.router, prefix="/onboarding")
    router.include_router(endpoints.tasks.router, prefix="/tasks")

    app = FastAPI()
    app.include_router(router)

    app.include_router(auth.router, prefix="/auth")

    return app
