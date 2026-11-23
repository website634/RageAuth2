from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from authgate import views
from authgate.domain.admin import commands
from authgate.domain.admin import exceptions as domain_exceptions
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork
from .admin_settings import AdminSettings

ADMIN_ALREADY_ONBOARDED_ERROR = "ADMIN_ALREADY_ONBOARDED"


class OnboardingRequest(BaseModel):
    inferred_settings: AdminSettings


class Onboarding(BaseModel):
    is_onboarded: bool


router = APIRouter()


@router.get(
    "/",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_onboarding(
    uow: SqlAlchemyUnitOfWork,
) -> Onboarding:
    is_onboarded = views.ui_admin.is_admin_onboarded(uow)
    return Onboarding(is_onboarded=is_onboarded)


@router.post("/", status_code=200)
async def onboard(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    data: OnboardingRequest,
) -> Onboarding:

    try:
        executor.handle(
            commands.OnboardAdmin(
                inferred_settings=data.inferred_settings,
            ),
        )
    except domain_exceptions.AlreadyOnboarded:
        raise HTTPException(409, ADMIN_ALREADY_ONBOARDED_ERROR)
    return await get_onboarding(uow)
