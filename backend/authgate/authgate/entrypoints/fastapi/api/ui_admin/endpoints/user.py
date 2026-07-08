from datetime import datetime
from typing import Annotated, Literal, Union
from uuid import UUID
from fastapi import APIRouter, HTTPException
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, model_validator
from authgate import views
from authgate.adapters.background_tasks import create_and_run_task
from authgate.domain.protection import commands
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    SqlAlchemyUnitOfWork,
    TaskBackend,
    TaskRepository,
)
from .tasks import Task, get_task

USERNAME_ALREADY_TAKEN_MESSAGE = "This username is already taken"


class CreateUserRequest(BaseModel):
    username: str
    password: str


class UserVariableUpsert(BaseModel):
    id: UUID | None = None
    name: str = Field(min_length=1, max_length=64)
    value: str


class UpdateUserRequest(BaseModel):
    allowed_number_of_devices: int
    allowed_number_of_simultaneous_sessions: int
    devices_to_unregister: list[UUID]
    user_variables_to_delete: list[UUID]
    user_variables_to_upsert: list[UserVariableUpsert] = []


class MembershipAdjustmentBase(BaseModel):
    id: UUID
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    occurred_at: datetime


class MembershipLicenseAdjustment(MembershipAdjustmentBase):
    type: Literal["license"]
    license_id: UUID


class MembershipAdminBulkAdjustment(MembershipAdjustmentBase):
    type: Literal["bulk"]
    adjustment_delta_minutes: int | None
    set_lifetime: bool
    remove_lifetime: bool
    reason: str | None


class MembershipLicenseDeletedAdjustment(MembershipAdjustmentBase):
    type: Literal["license_deleted"]
    license_id: UUID
    license_limited_to_minutes: int | None


class MembershipAdminApiAdjustment(MembershipAdjustmentBase):
    type: Literal["admin_api"]
    adjustment_delta_minutes: int


MembershipAdjustment = Annotated[
    Union[
        MembershipLicenseAdjustment,
        MembershipAdminBulkAdjustment,
        MembershipLicenseDeletedAdjustment,
        MembershipAdminApiAdjustment,
    ],
    Field(discriminator="type"),
]


class Membership(BaseModel):
    is_active: bool
    active_until: datetime | None
    is_lifetime: bool
    adjustments: list[MembershipAdjustment]


class Device(BaseModel):
    id: UUID
    hardware_id: str
    gpu_hardware_id: str | None = None
    registered_at: datetime


class KnownIpAddress(BaseModel):
    id: UUID
    ip_address: str
    last_seen_at: datetime


class BanStatus(BaseModel):
    status: Literal["never_banned", "banned", "unbanned"]
    decided_at: datetime | None


class UserVariable(BaseModel):
    id: UUID
    name: str
    value: str


class User(BaseModel):
    id: UUID
    application_id: UUID
    username: str
    membership: Membership
    credential_type: Literal["username_password", "license_code"]
    allowed_number_of_devices: int
    allowed_number_of_simultaneous_sessions: int
    registered_devices: list[Device]
    known_ip_addresses: list[KnownIpAddress]
    user_variables: list[UserVariable]
    ban_status: BanStatus


class CompactMembership(BaseModel):
    is_active: bool
    active_until: datetime | None
    is_lifetime: bool
    adjustment_count: int


class CompactUser(BaseModel):
    id: UUID
    application_id: UUID
    username: str
    membership: CompactMembership
    credential_type: Literal["username_password", "license_code"]
    is_banned: bool


class BulkAdjustMembershipsRequest(BaseModel):
    user_ids: list[UUID]
    adjustment_delta_minutes: int | None
    set_lifetime: bool
    remove_lifetime: bool
    reason: str | None

    @model_validator(mode="after")
    def validate_adjustment_parameters(self):
        if self.set_lifetime and self.remove_lifetime:
            raise ValueError("Cannot set and remove lifetime at the same time")

        if self.adjustment_delta_minutes is not None and self.set_lifetime:
            raise ValueError("Cannot set both adjustment delta minutes and lifetime")

        return self


class BulkDeleteUsersRequest(BaseModel):
    user_ids: list[UUID]


class BulkSetUserVariableRequest(BaseModel):
    user_ids: list[UUID]
    name: str = Field(min_length=1, max_length=64)
    value: str


class BulkDeleteUserVariableRequest(BaseModel):
    user_ids: list[UUID]
    name: str = Field(min_length=1, max_length=64)


class BanUserRequest(BaseModel):
    reason: str | None


class ChangeUserPasswordRequest(BaseModel):
    new_password: str


router = APIRouter()


@router.post(
    "/{application_id}/users",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def create_user(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    user_data: CreateUserRequest,
    application_id: str,
) -> User:
    if views.common.is_username_taken(application_id, user_data.username, uow):
        raise RequestValidationError(
            [{"loc": ["body", "username"], "msg": USERNAME_ALREADY_TAKEN_MESSAGE}]
        )

    obj_id, obj_application_id = executor.handle(
        commands.CreateUser(
            application_id=application_id,
            username=user_data.username,
            password=user_data.password,
        ),
    )

    return await get_user(uow, obj_id, obj_application_id)


@router.put(
    "/{application_id}/users/{id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def update_user(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    user_data: UpdateUserRequest,
    id: UUID,
    application_id: str,
) -> User:
    executor.handle(
        commands.UpdateUser(
            application_id=application_id,
            user_id=id,
            allowed_number_of_devices=user_data.allowed_number_of_devices,
            allowed_number_of_simultaneous_sessions=user_data.allowed_number_of_simultaneous_sessions,
            devices_to_unregister=user_data.devices_to_unregister,
            user_variables_to_delete=user_data.user_variables_to_delete,
            user_variables_to_upsert=[
                commands.UpdateUser.UserVariableUpsert(
                    id=variable.id,
                    name=variable.name,
                    value=variable.value,
                )
                for variable in user_data.user_variables_to_upsert
            ],
        ),
    )

    return await get_user(uow, id, application_id)


@router.post(
    "/{application_id}/users/{id}/ban",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def ban_user(
    executor: Executor,
    application_id: str,
    id: UUID,
    data: BanUserRequest,
) -> dict:

    ban_ids = executor.handle(
        commands.BanUser(
            application_id=application_id,
            user_id=id,
            reason=data.reason,
        ),
    )

    return {"ban_ids": ban_ids}


@router.delete(
    "/{application_id}/users/{id}",
    status_code=204,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def delete_user(
    executor: Executor,
    application_id: str,
    id: UUID,
) -> None:
    executor.handle(
        commands.DeleteUser(
            application_id=application_id,
            user_id=id,
        ),
    )


@router.post(
    "/{application_id}/users/{id}/change_password",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def change_user_password(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
    data: ChangeUserPasswordRequest,
) -> User:
    executor.handle(
        commands.ChangeUserPassword(
            application_id=application_id,
            user_id=id,
            new_password=data.new_password,
        ),
    )

    return await get_user(uow, id, application_id)


@router.get(
    "/{application_id}/users/{id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_user(
    uow: SqlAlchemyUnitOfWork,
    id: UUID,
    application_id: str,
) -> User:
    rv = views.ui_admin.get_user(application_id, id, uow)
    if not rv:
        raise HTTPException(404)
    return rv


@router.get(
    "/{application_id}/users",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def list_users(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> list[CompactUser]:
    return views.ui_admin.list_users(application_id, uow)


@router.post(
    "/{application_id}/users/tasks/bulk_adjust_memberships",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def bulk_adjust_memberships(
    task_backend: TaskBackend,
    application_id: UUID,
    data: BulkAdjustMembershipsRequest,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
) -> Task:
    cmd = commands.BulkAdjustMemberships(
        application_id=application_id,
        user_ids=data.user_ids,
        adjustment_delta_minutes=data.adjustment_delta_minutes,
        set_lifetime=data.set_lifetime,
        remove_lifetime=data.remove_lifetime,
        reason=data.reason,
    )

    task = create_and_run_task(cmd, task_backend, task_repository)

    return await get_task(task.id, uow)


@router.post(
    "/{application_id}/users/tasks/bulk_delete_users",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def bulk_delete_users(
    task_backend: TaskBackend,
    application_id: UUID,
    data: BulkDeleteUsersRequest,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
) -> Task:
    cmd = commands.BulkDeleteUsers(
        application_id=application_id,
        user_ids=data.user_ids,
    )

    task = create_and_run_task(cmd, task_backend, task_repository)

    return await get_task(task.id, uow)


@router.post(
    "/{application_id}/users/tasks/bulk_set_user_variable",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def bulk_set_user_variable(
    task_backend: TaskBackend,
    application_id: UUID,
    data: BulkSetUserVariableRequest,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
) -> Task:
    cmd = commands.BulkSetUserVariable(
        application_id=application_id,
        user_ids=data.user_ids,
        name=data.name,
        value=data.value,
    )

    task = create_and_run_task(cmd, task_backend, task_repository)

    return await get_task(task.id, uow)


@router.post(
    "/{application_id}/users/tasks/bulk_delete_user_variable",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def bulk_delete_user_variable(
    task_backend: TaskBackend,
    application_id: UUID,
    data: BulkDeleteUserVariableRequest,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
) -> Task:
    cmd = commands.BulkDeleteUserVariable(
        application_id=application_id,
        user_ids=data.user_ids,
        name=data.name,
    )

    task = create_and_run_task(cmd, task_backend, task_repository)

    return await get_task(task.id, uow)
