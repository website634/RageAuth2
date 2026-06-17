from datetime import datetime
from uuid import UUID
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from authgate import views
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


@router.get("/", status_code=200)
async def get_visible_tasks(
    uow: SqlAlchemyUnitOfWork,
    application_id: str = Query(..., description="Application ID to filter tasks"),
    task_types: list[str] = Query(..., description="List of task types to filter by"),
) -> list[Task]:
    return views.ui_admin.get_visible_tasks_of_application(
        application_id, task_types, uow
    )


@router.get(
    "/{task_id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_task(
    task_id: UUID,
    uow: SqlAlchemyUnitOfWork,
) -> Task:
    rv = views.ui_admin.get_task(task_id, uow)
    if rv is None:
        raise HTTPException(404)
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
) -> Task:
    existing_task = views.ui_admin.get_task(task_id, uow)
    if existing_task is None:
        raise HTTPException(404)

    dismiss_task(task_id, task_repository)

    return await get_task(task_id, uow)
