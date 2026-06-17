from datetime import datetime
from typing import Literal
from uuid import UUID
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from authgate import views
from authgate.adapters.background_tasks import create_and_run_task
from authgate.domain.protection import commands, model
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    SqlAlchemyUnitOfWork,
    TaskBackend,
    TaskRepository,
)
from .tasks import Task, get_task


class BanDecision(BaseModel):
    sequence: int
    ban_id: UUID
    application_id: UUID
    status: model.BanStatus
    reason: str | None
    decided_by: model.DecidedBy
    decided_at: datetime


class Ban(BaseModel):
    id: UUID
    application_id: UUID
    type: model.BanType
    identifier: str
    username: str | None
    license_code: str | None
    status: model.BanStatus
    is_active: bool
    decisions: list[BanDecision]


class CompactBan(BaseModel):
    id: UUID
    application_id: UUID
    type: model.BanType
    identifier: str
    username: str | None
    license_code: str | None
    status: model.BanStatus
    is_active: bool
    decision_count: int
    latest_decision_at: datetime


class CreateBanRequest(BaseModel):
    type: Literal[model.BanType.IP_ADDRESS, model.BanType.HARDWARE_ID]
    identifier: str
    reason: str | None


class ReportRequest(BaseModel):
    reason: str | None


class UnbanRequest(BaseModel):
    reason: str | None


class BulkDeleteBansRequest(BaseModel):
    ban_ids: list[UUID]


router = APIRouter()


@router.get(
    "/{application_id}/bans/{id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_ban(
    uow: SqlAlchemyUnitOfWork,
    id: UUID,
    application_id: str,
) -> Ban:
    rv = views.ui_admin.get_ban(application_id, id, uow)
    if not rv:
        raise HTTPException(404)
    return rv


@router.get(
    "/{application_id}/bans",
    status_code=200,
)
async def list_bans(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> list[CompactBan]:
    return views.ui_admin.list_bans(application_id, uow)


@router.post(
    "/{application_id}/bans",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def create_ban(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    data: CreateBanRequest,
    application_id: str,
) -> Ban:
    ban_id = executor.handle(
        commands.CreateBan(
            application_id=application_id,
            type=data.type,
            identifier=data.identifier,
            reason=data.reason,
        ),
    )

    return await get_ban(uow, ban_id, application_id)


@router.post(
    "/{application_id}/bans/{id}/report",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def report_ban(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    data: ReportRequest,
    application_id: str,
    id: UUID,
) -> Ban:
    ban_id = executor.handle(
        commands.Report(application_id=application_id, ban_id=id, reason=data.reason),
    )

    return await get_ban(uow, ban_id, application_id)


@router.post(
    "/{application_id}/bans/{id}/unban",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def unban_ban(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    data: UnbanRequest,
    application_id: str,
    id: UUID,
) -> Ban:
    ban_id = executor.handle(
        commands.Unban(application_id=application_id, ban_id=id, reason=data.reason),
    )

    return await get_ban(uow, ban_id, application_id)


@router.delete(
    "/{application_id}/bans/{id}",
    status_code=204,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def delete_ban(
    executor: Executor,
    application_id: str,
    id: UUID,
) -> None:
    executor.handle(
        commands.DeleteBan(application_id=application_id, ban_id=id),
    )


@router.post(
    "/{application_id}/bans/tasks/bulk_delete_bans",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def bulk_delete_bans(
    task_backend: TaskBackend,
    application_id: UUID,
    data: BulkDeleteBansRequest,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
) -> Task:
    cmd = commands.BulkDeleteBans(
        application_id=application_id,
        ban_ids=data.ban_ids,
    )

    task = create_and_run_task(cmd, task_backend, task_repository)

    return await get_task(task.id, uow)
