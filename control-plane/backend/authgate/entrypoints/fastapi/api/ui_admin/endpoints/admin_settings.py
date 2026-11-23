from typing import Literal
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from pydantic_extra_types.timezone_name import TimeZoneName, get_timezones
from authgate import views
from authgate.domain.admin import commands
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork

DateFormat = Literal[
    "MM/DD/YYYY",
    "DD/MM/YYYY",
    "DD.MM.YYYY",
    "DD-MM-YYYY",
    "YYYY-MM-DD",
    "YYYY/MM/DD",
    "YYYY.MM.DD",
]
TimeFormat = Literal["1:00pm", "13:00"]


class UpdateAdminSettingsRequest(BaseModel):
    time_zone: TimeZoneName
    date_format: DateFormat
    time_format: TimeFormat


class AdminSettings(BaseModel):
    time_zone: TimeZoneName
    date_format: DateFormat
    time_format: TimeFormat


class AdminSettingsOptions(BaseModel):
    time_zone: list[TimeZoneName]
    date_format: list[DateFormat]
    time_format: list[TimeFormat]


router = APIRouter()


@router.put("/", status_code=200)
async def update_admin_settings(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    data: UpdateAdminSettingsRequest,
) -> AdminSettings:
    executor.handle(
        commands.UpdateAdminSettings(
            time_zone=data.time_zone,
            date_format=data.date_format,
            time_format=data.time_format,
        ),
    )

    return await get_admin_settings(uow)


@router.get(
    "/",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_admin_settings(
    uow: SqlAlchemyUnitOfWork,
) -> AdminSettings:
    rv = views.ui_admin.get_admin_settings(uow)
    if not rv:
        raise HTTPException(404)
    return rv


@router.get(
    "/options",
    status_code=200,
)
async def get_options() -> AdminSettingsOptions:
    return {
        "time_zone": get_timezones(),
        "date_format": list(DateFormat.__args__),
        "time_format": list(TimeFormat.__args__),
    }
