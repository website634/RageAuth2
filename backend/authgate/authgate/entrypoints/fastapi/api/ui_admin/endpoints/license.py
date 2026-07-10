from typing import Literal
from uuid import UUID
from fastapi import APIRouter, HTTPException
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, PositiveInt
from sqlalchemy import text
from authgate import views
from authgate.adapters.background_tasks import create_and_run_task
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as domain_exceptions
from authgate.domain.protection import license_codes
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    SqlAlchemyUnitOfWork,
    TaskBackend,
    TaskRepository,
)
from authgate.service_layer import exceptions as service_exceptions
from .tasks import Task, get_task

CODE_ALREADY_TAKEN_MESSAGE = "This code is already taken"
LICENSE_ALREADY_ACTIVATED_MESSAGE = "This license has already been activated"
NO_UPGRADE_POSSIBLE_MESSAGE = (
    "No upgrade possible. User already has a lifetime membership"
)
LicenseCodeCharacterSet = Literal[
    "upper_alnum",
    "lower_alnum",
    "letters",
    "lower_letters",
    "numbers",
    "hex",
]


class CreateLicenseRequest(BaseModel):
    code: str
    is_credentials_license: bool
    limited_to_minutes: PositiveInt | None
    license_type_id: UUID | None = None


class UpdateLicenseRequest(BaseModel):
    code: str
    is_credentials_license: bool
    limited_to_minutes: PositiveInt | None
    license_type_id: UUID | None = None


class ActivateLicenseRequest(BaseModel):
    user_id: UUID


class GenerateLicensesInBulkRequest(BaseModel):
    is_credentials_license: bool
    limited_to_minutes: PositiveInt | None
    number_of_licenses: PositiveInt
    license_type_id: UUID | None = None
    code_prefix: str = Field(default="", max_length=license_codes.LICENSE_CODE_PREFIX_MAX_LENGTH)
    code_pattern: str = Field(
        default=license_codes.DEFAULT_LICENSE_CODE_PATTERN,
        min_length=1,
        max_length=license_codes.LICENSE_CODE_MAX_LENGTH,
    )
    code_character_set: LicenseCodeCharacterSet = (
        license_codes.DEFAULT_LICENSE_CODE_CHARACTER_SET
    )
    note: str | None = Field(default=None, max_length=500)


class BulkDeleteLicensesRequest(BaseModel):
    license_ids: list[UUID]
    revoke_granted_time: bool


class LicenseNoteRequest(BaseModel):
    note: str | None = None


class AddTimeToUnusedLicensesRequest(BaseModel):
    minutes: PositiveInt


class BulkLicenseMutationResult(BaseModel):
    affected: int


class LicenseExistsResponse(BaseModel):
    exists: bool


class License(BaseModel):
    id: UUID
    application_id: UUID
    code: str
    is_credentials_license: bool
    limited_to_minutes: int | None
    note: str | None = None
    is_banned: bool = False
    activated_by_user_id: UUID | None
    license_type_id: UUID | None = None
    license_type_name: str | None = None
    reseller_id: UUID | None = None
    reseller_name: str | None = None
    hardware_ids: list[str] = Field(default_factory=list)
    gpu_hardware_ids: list[str] = Field(default_factory=list)


router = APIRouter()


def apply_license_type_overrides(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID | str,
    data: CreateLicenseRequest | UpdateLicenseRequest | GenerateLicensesInBulkRequest,
) -> None:
    if not data.license_type_id:
        return
    with uow:
        license_type = (
            uow.session.execute(
                text(
                    """
                    SELECT limited_to_minutes, is_credentials_license
                    FROM license_type
                    WHERE application_id = :application_id
                      AND id = :license_type_id
                      AND is_active = true
                    """
                ),
                {
                    "application_id": application_id,
                    "license_type_id": data.license_type_id,
                },
            )
            .mappings()
            .one_or_none()
        )
    if not license_type:
        raise RequestValidationError(
            [{"loc": ["body", "license_type_id"], "msg": "License type not found"}]
        )
    data.limited_to_minutes = license_type["limited_to_minutes"]
    data.is_credentials_license = license_type["is_credentials_license"]


def validate_license_generation_format(data: GenerateLicensesInBulkRequest) -> None:
    try:
        license_codes.validate_license_code_generation_options(
            prefix=data.code_prefix,
            pattern=data.code_pattern,
            character_set_name=data.code_character_set,
            count=data.number_of_licenses,
        )
    except ValueError as exc:
        message = str(exc)
        field = "code_pattern"
        if "Prefix" in message or "prefix" in message:
            field = "code_prefix"
        elif "character set" in message:
            field = "code_character_set"
        elif "Number of licenses" in message:
            field = "number_of_licenses"
        raise RequestValidationError([{"loc": ["body", field], "msg": message}])


def get_activated_license_user(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    license_id: UUID,
):
    return (
        uow.session.execute(
            text(
                """
                SELECT m.user_id
                FROM license l
                JOIN membership_license_adjustment mla
                  ON l.id = mla.license_id
                 AND l.application_id = mla.application_id
                JOIN membership m
                  ON mla.membership_id = m.id
                 AND mla.application_id = m.application_id
                WHERE l.application_id = :application_id
                  AND l.id = :license_id
                  AND l.is_deleted = false
                LIMIT 1
                """
            ),
            {"application_id": application_id, "license_id": license_id},
        )
        .mappings()
        .one_or_none()
    )


@router.post(
    "/{application_id}/licenses",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def create_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    license_data: CreateLicenseRequest,
    application_id: str,
) -> License:
    apply_license_type_overrides(uow, application_id, license_data)
    code_already_exists = views.ui_admin.check_license_exists_by_code(
        application_id, license_data.code, uow
    )
    if code_already_exists:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": CODE_ALREADY_TAKEN_MESSAGE}]
        )

    obj_id = executor.handle(
        commands.CreateLicense(
            application_id=application_id,
            code=license_data.code,
            is_credentials_license=license_data.is_credentials_license,
            limited_to_minutes=license_data.limited_to_minutes,
            license_type_id=license_data.license_type_id,
        ),
    )

    return await get_license(uow, obj_id, application_id)


@router.put(
    "/{application_id}/licenses/{id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def update_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    license_data: UpdateLicenseRequest,
    id: UUID,
    application_id: str,
) -> License:
    apply_license_type_overrides(uow, application_id, license_data)
    try:
        executor.handle(
            commands.UpdateLicense(
                id=id,
                application_id=application_id,
                code=license_data.code,
                is_credentials_license=license_data.is_credentials_license,
                limited_to_minutes=license_data.limited_to_minutes,
                license_type_id=license_data.license_type_id,
            ),
        )
    except service_exceptions.ActivatedLicenseImmutable:
        raise RequestValidationError(
            [{"loc": ["body"], "msg": "This license has already been activated"}]
        )
    except service_exceptions.LicenseCodeTaken:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": CODE_ALREADY_TAKEN_MESSAGE}]
        )

    return await get_license(uow, id, application_id)


@router.get(
    "/{application_id}/licenses/exists/by_code/{code}",
    status_code=200,
)
async def license_exists_by_code(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    code: str,
) -> LicenseExistsResponse:
    return LicenseExistsResponse(
        exists=views.ui_admin.check_license_exists_by_code(application_id, code, uow)
    )


@router.get(
    "/{application_id}/licenses/by_code/{code}",
    status_code=200,
)
async def get_license_by_code(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    code: str,
) -> License:
    with uow:
        row = (
            uow.session.execute(
                text(
                    """
                    SELECT id
                    FROM license
                    WHERE application_id = :application_id
                      AND code = :code
                      AND is_deleted = false
                    """
                ),
                {"application_id": application_id, "code": code},
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "License not found")
    return await get_license(uow, row["id"], application_id)


@router.get(
    "/{application_id}/licenses/{id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_license(
    uow: SqlAlchemyUnitOfWork,
    id: UUID,
    application_id: str,
) -> License:
    rv = views.ui_admin.get_license(application_id, id, uow)
    if not rv:
        raise HTTPException(404)
    return rv


@router.post(
    "/{application_id}/licenses/{id}/note",
    status_code=200,
)
async def set_license_note(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
    data: LicenseNoteRequest,
) -> License:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE license
                SET note = :note, updated_at = now()
                WHERE application_id = :application_id AND id = :id AND is_deleted = false
                """
            ),
            {"application_id": application_id, "id": id, "note": data.note},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "License not found")
        uow.commit()
    return await get_license(uow, id, application_id)


@router.post(
    "/{application_id}/licenses/{id}/ban",
    status_code=200,
)
async def ban_license(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
) -> License:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE license
                SET is_banned = true, updated_at = now()
                WHERE application_id = :application_id AND id = :id AND is_deleted = false
                """
            ),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "License not found")
        uow.commit()
    return await get_license(uow, id, application_id)


@router.post(
    "/{application_id}/licenses/{id}/unban",
    status_code=200,
)
async def unban_license(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
) -> License:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE license
                SET is_banned = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id AND is_deleted = false
                """
            ),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "License not found")
        uow.commit()
    return await get_license(uow, id, application_id)


@router.post(
    "/{application_id}/licenses/{id}/reset_hwid",
    status_code=200,
)
async def reset_license_hwid(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
) -> License:
    with uow:
        user_row = get_activated_license_user(uow, application_id, id)
        if not user_row:
            raise HTTPException(404, "Activated license user not found")

        device_rows = (
            uow.session.execute(
                text(
                    """
                    SELECT id
                    FROM device
                    WHERE application_id = :application_id
                      AND user_id = :user_id
                    """
                ),
                {"application_id": application_id, "user_id": user_row["user_id"]},
            )
            .mappings()
            .all()
        )
        device_ids = {row["id"] for row in device_rows}

        if device_ids:
            for session in uow.sessions.get_active_sessions_for_user(user_row["user_id"]):
                if session.device_id in device_ids:
                    uow.sessions.delete(session)

            uow.session.execute(
                text(
                    """
                    DELETE FROM device
                    WHERE application_id = :application_id
                      AND user_id = :user_id
                    """
                ),
                {"application_id": application_id, "user_id": user_row["user_id"]},
            )

        uow.commit()
    return await get_license(uow, id, application_id)


@router.post(
    "/{application_id}/licenses/{id}/reset_gpu_hwid",
    status_code=200,
)
async def reset_license_gpu_hwid(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
) -> License:
    with uow:
        user_row = get_activated_license_user(uow, application_id, id)
        if not user_row:
            raise HTTPException(404, "Activated license user not found")

        uow.session.execute(
            text(
                """
                UPDATE device
                SET gpu_hardware_id = NULL
                WHERE application_id = :application_id
                  AND user_id = :user_id
                  AND gpu_hardware_id IS NOT NULL
                """
            ),
            {"application_id": application_id, "user_id": user_row["user_id"]},
        )
        uow.commit()
    return await get_license(uow, id, application_id)


@router.get(
    "/{application_id}/licenses",
    status_code=200,
)
async def list_licenses(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> list[License]:
    return views.ui_admin.list_licenses(application_id, uow)


@router.post(
    "/{application_id}/licenses/bulk/add_time_unused",
    status_code=200,
)
async def add_time_to_unused_licenses(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    data: AddTimeToUnusedLicensesRequest,
) -> BulkLicenseMutationResult:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE license
                SET limited_to_minutes = limited_to_minutes + :minutes,
                    updated_at = now()
                WHERE application_id = :application_id
                  AND activated = false
                  AND is_deleted = false
                  AND limited_to_minutes IS NOT NULL
                """
            ),
            {"application_id": application_id, "minutes": data.minutes},
        )
        affected = result.rowcount or 0
        uow.commit()
    return BulkLicenseMutationResult(affected=affected)


async def _bulk_soft_delete_licenses(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    activated_filter: bool | None,
) -> BulkLicenseMutationResult:
    if activated_filter is None:
        where_activated = ""
        params = {"application_id": application_id}
    else:
        where_activated = "AND activated = :activated"
        params = {"application_id": application_id, "activated": activated_filter}
    with uow:
        result = uow.session.execute(
            text(
                f"""
                UPDATE license
                SET is_deleted = true, updated_at = now()
                WHERE application_id = :application_id
                  AND is_deleted = false
                  {where_activated}
                """
            ),
            params,
        )
        affected = result.rowcount or 0
        uow.commit()
    return BulkLicenseMutationResult(affected=affected)


@router.post(
    "/{application_id}/licenses/bulk/delete_all",
    status_code=200,
)
async def delete_all_licenses(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> BulkLicenseMutationResult:
    return await _bulk_soft_delete_licenses(uow, application_id, None)


@router.post(
    "/{application_id}/licenses/bulk/delete_used",
    status_code=200,
)
async def delete_used_licenses(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> BulkLicenseMutationResult:
    return await _bulk_soft_delete_licenses(uow, application_id, True)


@router.post(
    "/{application_id}/licenses/bulk/delete_unused",
    status_code=200,
)
async def delete_unused_licenses(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> BulkLicenseMutationResult:
    return await _bulk_soft_delete_licenses(uow, application_id, False)


@router.delete(
    "/{application_id}/licenses/{id}",
    status_code=204,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def delete_license(
    executor: Executor,
    id: UUID,
    application_id: str,
    revoke_granted_time: bool,
) -> None:
    executor.handle(
        commands.DeleteLicense(
            id=id,
            application_id=application_id,
            revoke_granted_time=revoke_granted_time,
        ),
    )

    return None


@router.post(
    "/{application_id}/licenses/{id}/activate",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def activate_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    data: ActivateLicenseRequest,
    id: UUID,
    application_id: str,
) -> License:
    try:
        executor.handle(
            commands.ActivateLicenseAsAdmin(
                application_id=application_id, license_id=id, user_id=data.user_id
            )
        )
    except domain_exceptions.LicenseAlreadyActivated:

        raise RequestValidationError(
            [{"loc": ["body", "user_id"], "msg": LICENSE_ALREADY_ACTIVATED_MESSAGE}]
        )
    except domain_exceptions.NoUpgradePossible:
        raise RequestValidationError(
            [{"loc": ["body", "user_id"], "msg": NO_UPGRADE_POSSIBLE_MESSAGE}]
        )

    return await get_license(uow, id, application_id)


@router.post(
    "/{application_id}/licenses/tasks/generate_bulk",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def generate_licenses_in_bulk(
    task_backend: TaskBackend,
    application_id: UUID,
    data: GenerateLicensesInBulkRequest,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
) -> Task:
    apply_license_type_overrides(uow, application_id, data)
    validate_license_generation_format(data)
    cmd = commands.GenerateLicensesInBulk(
        application_id=application_id,
        is_credentials_license=data.is_credentials_license,
        limited_to_minutes=data.limited_to_minutes,
        number_of_licenses=data.number_of_licenses,
        license_type_id=data.license_type_id,
        code_prefix=data.code_prefix,
        code_pattern=data.code_pattern,
        code_character_set=data.code_character_set,
        note=data.note.strip() if data.note else None,
    )

    task = create_and_run_task(cmd, task_backend, task_repository)

    return await get_task(task.id, uow)


@router.post(
    "/{application_id}/licenses/tasks/bulk_delete_licenses",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def bulk_delete_licenses(
    task_backend: TaskBackend,
    application_id: UUID,
    data: BulkDeleteLicensesRequest,
    uow: SqlAlchemyUnitOfWork,
    task_repository: TaskRepository,
) -> Task:
    cmd = commands.BulkDeleteLicenses(
        application_id=application_id,
        license_ids=data.license_ids,
        revoke_granted_time=data.revoke_granted_time,
    )

    task = create_and_run_task(cmd, task_backend, task_repository)

    return await get_task(task.id, uow)
