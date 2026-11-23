from datetime import datetime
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
from authgate.monitoring import queue_audit_monitor_event
from authgate.entrypoints.fastapi.api.ui_admin.generation_defaults import GenerationDefaults, load_defaults, save_defaults
from authgate.service_layer import exceptions as service_exceptions
from authgate.service_layer import handlers
from .tasks import Task, get_task

CODE_ALREADY_TAKEN_MESSAGE = "This code is already taken"
LICENSE_ALREADY_ACTIVATED_MESSAGE = "This license has already been activated"
NO_UPGRADE_POSSIBLE_MESSAGE = (
    "No upgrade possible. User already has a lifetime membership"
)
LicenseCodeCharacterSet = Literal[
    "upper_alnum",
    "lower_alnum",
    "mixed_alnum",
    "letters",
    "lower_letters",
    "mixed_letters",
    "numbers",
    "hex",
]


class CreateLicenseRequest(BaseModel):
    code: str
    is_credentials_license: bool
    limited_to_minutes: PositiveInt | None = Field(
        le=license_codes.MAX_LICENSE_DURATION_MINUTES
    )
    license_type_id: UUID | None = None


class UpdateLicenseRequest(BaseModel):
    code: str
    is_credentials_license: bool
    limited_to_minutes: PositiveInt | None = Field(
        le=license_codes.MAX_LICENSE_DURATION_MINUTES
    )
    license_type_id: UUID | None = None


class ActivateLicenseRequest(BaseModel):
    user_id: UUID


class GenerateLicensesInBulkRequest(BaseModel):
    is_credentials_license: bool
    limited_to_minutes: PositiveInt | None = Field(
        le=license_codes.MAX_LICENSE_DURATION_MINUTES
    )
    number_of_licenses: int = Field(
        ge=1, le=license_codes.MAX_BULK_LICENSE_GENERATION_COUNT
    )
    license_type_id: UUID | None = None
    code_prefix: str = Field(
        default="", max_length=license_codes.LICENSE_CODE_PREFIX_MAX_LENGTH
    )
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


class LicenseIpAddress(BaseModel):
    ip_address: str
    last_seen_at: datetime


class License(BaseModel):
    id: UUID
    application_id: UUID
    code: str
    created_at: datetime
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
    known_ip_addresses: list[LicenseIpAddress] = Field(default_factory=list)
    active_until: datetime | None = None
    is_lifetime: bool | None = None
    is_frozen: bool = False
    frozen_at: datetime | None = None
    remaining_seconds: int | None = None


router = APIRouter()


@router.get("/{application_id}/license-generation-defaults")
async def get_generation_defaults(application_id: UUID, uow: SqlAlchemyUnitOfWork) -> GenerationDefaults:
    if not views.ui_admin.get_application(application_id, uow):
        raise HTTPException(404, "Application not found")
    try:
        return load_defaults(application_id)
    except (OSError, ValueError):
        raise HTTPException(503, "Saved generator settings are unavailable") from None


@router.put("/{application_id}/license-generation-defaults")
async def update_generation_defaults(application_id: UUID, data: GenerationDefaults, uow: SqlAlchemyUnitOfWork) -> GenerationDefaults:
    if not views.ui_admin.get_application(application_id, uow):
        raise HTTPException(404, "Application not found")
    if data.license_type_id:
        probe = GenerateLicensesInBulkRequest(number_of_licenses=data.number_of_licenses, limited_to_minutes=None, is_credentials_license=True, license_type_id=data.license_type_id)
        apply_license_type_overrides(uow, application_id, probe)
    try:
        save_defaults(application_id, data)
    except OSError:
        raise HTTPException(503, "Generator settings could not be saved") from None
    return data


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
                text("""
                    SELECT limited_to_minutes, is_credentials_license
                    FROM license_type
                    WHERE application_id = :application_id
                      AND id = :license_type_id
                      AND is_active = true
                    """),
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
            text("""
                SELECT m.user_id
                FROM license l
                JOIN membership_license_adjustment mla
                  ON l.id = mla.license_id
                 AND l.application_id = mla.application_id
                 AND mla.revoked_at IS NULL
                JOIN membership m
                  ON mla.membership_id = m.id
                 AND mla.application_id = m.application_id
                WHERE l.application_id = :application_id
                  AND l.id = :license_id
                  AND l.is_deleted = false
                LIMIT 1
                """),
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
                text("""
                    SELECT id
                    FROM license
                    WHERE application_id = :application_id
                      AND code = :code
                      AND is_deleted = false
                    """),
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
            text("""
                UPDATE license
                SET note = :note, updated_at = now()
                WHERE application_id = :application_id AND id = :id AND is_deleted = false
                """),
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
        handlers.lock_license_ban_transition(uow, application_id)
        result = uow.session.execute(
            text("""
                UPDATE license
                SET is_banned = true, updated_at = now()
                WHERE application_id = :application_id AND id = :id AND is_deleted = false
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "License not found")
        handlers.revoke_license_user_sessions(uow, UUID(application_id), id)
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
            text("""
                UPDATE license
                SET is_banned = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id AND is_deleted = false
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "License not found")
        uow.commit()
    return await get_license(uow, id, application_id)


def raise_license_freeze_error(error):
    if isinstance(error, service_exceptions.NotFoundException):
        raise HTTPException(status_code=404, detail="License not found")
    if isinstance(error, domain_exceptions.LicenseNotActivated):
        raise HTTPException(status_code=409, detail="License is not activated")
    if isinstance(error, domain_exceptions.MembershipAlreadyFrozen):
        raise HTTPException(status_code=409, detail="License is already frozen")
    if isinstance(error, domain_exceptions.MembershipNotFrozen):
        raise HTTPException(status_code=409, detail="License is not frozen")
    if isinstance(error, domain_exceptions.MembershipFrozenByAnotherLicense):
        raise HTTPException(
            status_code=409,
            detail="This membership was frozen by another license",
        )
    if isinstance(error, domain_exceptions.InactiveMembership):
        raise HTTPException(
            status_code=409,
            detail="Expired licenses cannot be frozen",
        )
    raise error


async def set_license_frozen(
    executor,
    uow,
    application_id,
    license_id,
    frozen,
):
    command_type = commands.FreezeLicense if frozen else commands.UnfreezeLicense
    try:
        executor.handle(
            command_type(
                application_id=application_id,
                license_id=license_id,
            )
        )
    except (
        service_exceptions.NotFoundException,
        domain_exceptions.LicenseNotActivated,
        domain_exceptions.MembershipAlreadyFrozen,
        domain_exceptions.MembershipNotFrozen,
        domain_exceptions.MembershipFrozenByAnotherLicense,
        domain_exceptions.InactiveMembership,
    ) as error:
        raise_license_freeze_error(error)
    return await get_license(uow, license_id, application_id)


@router.post(
    "/{application_id}/licenses/{id}/freeze",
    status_code=200,
)
async def freeze_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
) -> License:
    return await set_license_frozen(
        executor,
        uow,
        application_id,
        id,
        True,
    )


@router.post(
    "/{application_id}/licenses/{id}/unfreeze",
    status_code=200,
)
async def unfreeze_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    id: UUID,
) -> License:
    return await set_license_frozen(
        executor,
        uow,
        application_id,
        id,
        False,
    )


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
                text("""
                    SELECT id
                    FROM device
                    WHERE application_id = :application_id
                      AND user_id = :user_id
                    """),
                {"application_id": application_id, "user_id": user_row["user_id"]},
            )
            .mappings()
            .all()
        )
        device_ids = {row["id"] for row in device_rows}

        if device_ids:
            for session in uow.sessions.get_active_sessions_for_user(
                user_row["user_id"]
            ):
                if session.device_id in device_ids:
                    uow.sessions.delete(session)

            uow.session.execute(
                text("""
                    DELETE FROM device
                    WHERE application_id = :application_id
                      AND user_id = :user_id
                    """),
                {"application_id": application_id, "user_id": user_row["user_id"]},
            )

        queue_audit_monitor_event(
            uow,
            application_id=str(application_id),
            actor_type="admin",
            actor_id=None,
            action="license.reset_machine_hwid",
            target_type="license",
            target_id=str(id),
            metadata={"devices_reset": len(device_ids), "gpu_hwid_changed": False},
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

        result = uow.session.execute(
            text("""
                UPDATE device
                SET gpu_hardware_id = NULL
                WHERE application_id = :application_id
                  AND user_id = :user_id
                  AND gpu_hardware_id IS NOT NULL
                """),
            {"application_id": application_id, "user_id": user_row["user_id"]},
        )
        queue_audit_monitor_event(
            uow,
            application_id=str(application_id),
            actor_type="admin",
            actor_id=None,
            action="license.reset_gpu_hwid",
            target_type="license",
            target_id=str(id),
            metadata={"devices_updated": result.rowcount or 0},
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
        gate_row = (
            uow.session.execute(
                text("""
                    SELECT license_gate_frozen_at
                    FROM application
                    WHERE id = :application_id
                    FOR SHARE
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .one_or_none()
        )
        if gate_row and gate_row["license_gate_frozen_at"] is not None:
            raise HTTPException(
                status_code=409,
                detail="Unused licenses cannot receive time while the application gate is frozen",
            )
        result = uow.session.execute(
            text("""
                UPDATE license
                SET limited_to_minutes = limited_to_minutes + :minutes,
                    updated_at = now()
                WHERE application_id = :application_id
                  AND activated = false
                  AND is_deleted = false
                  AND limited_to_minutes IS NOT NULL
                """),
            {"application_id": application_id, "minutes": data.minutes},
        )
        affected = result.rowcount or 0
        queue_audit_monitor_event(
            uow,
            application_id=str(application_id),
            actor_type="admin",
            actor_id=None,
            action="license.bulk_add_time_unused",
            target_type="license",
            target_id=None,
            metadata={"minutes": data.minutes, "affected": affected},
        )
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
        where_activated = "AND l.activated = :activated"
        params = {"application_id": application_id, "activated": activated_filter}
    with uow:
        gate_row = (
            uow.session.execute(
                text("""
                    SELECT license_gate_frozen_at
                    FROM application
                    WHERE id = :application_id
                    FOR SHARE
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .one_or_none()
        )
        if gate_row and gate_row["license_gate_frozen_at"] is not None:
            raise domain_exceptions.LicenseGateMutationNotAllowed()
        uow.session.execute(
            text(f"""
                UPDATE membership m
                SET active_until = CASE
                        WHEN m.is_lifetime OR m.active_until IS NULL
                            THEN m.active_until
                        ELSE m.active_until + (now() - m.frozen_at)
                    END,
                    frozen_at = NULL,
                    frozen_by_license_id = NULL,
                    session_invalid_before = CASE
                        WHEN m.session_invalid_before IS NULL
                          OR m.session_invalid_before < now()
                            THEN now()
                        ELSE m.session_invalid_before
                    END,
                    updated_at = now()
                FROM license l
                WHERE m.application_id = :application_id
                  AND m.application_id = l.application_id
                  AND m.frozen_by_license_id = l.id
                  AND l.is_deleted = false
                  {where_activated}
                """),
            params,
        )
        result = uow.session.execute(
            text(f"""
                UPDATE license l
                SET is_deleted = true, updated_at = now()
                WHERE l.application_id = :application_id
                  AND l.is_deleted = false
                  {where_activated}
                """),
            params,
        )
        affected = result.rowcount or 0
        queue_audit_monitor_event(
            uow,
            application_id=str(application_id),
            actor_type="admin",
            actor_id=None,
            action="license.bulk_delete",
            target_type="license",
            target_id=None,
            metadata={"activated_filter": activated_filter, "affected": affected},
        )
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
