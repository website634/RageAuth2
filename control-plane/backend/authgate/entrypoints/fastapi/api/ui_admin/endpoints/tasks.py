from datetime import datetime
from uuid import UUID
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from authgate import views
from authgate.entrypoints.fastapi.api.ui_admin.dependencies.auth import CurrentAdmin
from authgate.adapters.background_tasks import dismiss_task
from authgate.adapters.background_tasks import model as background_tasks_model
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import (
    SqlAlchemyUnitOfWork,
    TaskRepository,
)


class Task(BaseModel):
    id: UUID
    type: str
    status: background_tasks_model.TaskStatus
    command_data: dict
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    result: dict | list[str] | list[tuple[str, str]] | None
    visible_to_user: bool


router = APIRouter()


def authorize_task(current_admin, application_id, task_type):
    if current_admin.admin_scope != "global" and str(application_id) not in current_admin.application_ids:
        raise HTTPException(403, "Task is outside this administrator's application scope")
    if current_admin.admin_role == "developer" and task_type != "GenerateLicensesInBulk":
        raise HTTPException(403, "This task is not available to developers")


def authorize_task_record(current_admin, task):
    authorize_task(current_admin, task.get("command_data", {}).get("application_id"), task.get("type"))


@router.get("/", status_code=200)
async def get_visible_tasks(
    uow: SqlAlchemyUnitOfWork,
    current_admin: CurrentAdmin,
    application_id: str = Query(..., description="Application ID to filter tasks"),
    task_types: list[str] = Query(..., description="List of task types to filter by"),
) -> list[Task]:
    if not task_types:
        raise HTTPException(422, "At least one task type is required")
    for task_type in task_types:
        authorize_task(current_admin, application_id, task_type)
    return views.ui_admin.get_visible_tasks_of_application(
        application_id, task_types, uow
    )


async def get_task(task_id, uow):
    rv = views.ui_admin.get_task(task_id, uow)
    if rv is None:
        raise HTTPException(404)
    return rv


@router.get(
    "/{task_id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_task_endpoint(
    task_id: UUID,
    uow: SqlAlchemyUnitOfWork,
    current_admin: CurrentAdmin,
) -> Task:
    rv = await get_task(task_id, uow)
    authorize_task_record(current_admin, rv)
    return rv


@router.post(
    "/{task_id}/dismiss",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def dismiss_task_endpoint(
    task_id: UUID,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
    current_admin: CurrentAdmin,
) -> Task:
    existing_task = views.ui_admin.get_task(task_id, uow)
    if existing_task is None:
        raise HTTPException(404)
    authorize_task_record(current_admin, existing_task)

    dismiss_task(task_id, task_repository)

    return await get_task(task_id, uow)
