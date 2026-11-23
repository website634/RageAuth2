from datetime import datetime
from typing import Literal
from uuid import UUID
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from authgate import views
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as protection_exceptions
from authgate.domain.protection import model
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    PasswordHasher,
    SqlAlchemyUnitOfWork,
)
from authgate.service_layer import exceptions as service_exceptions
from .dependencies.auth import AuthenticatedApplication

router = APIRouter()


class UsernamePasswordCredentials(BaseModel):
    username: str
    password: str


class LicenseCodeCredentials(BaseModel):
    code: str


class ResetDevicesRequest(BaseModel):
    credentials: UsernamePasswordCredentials | LicenseCodeCredentials


class Device(BaseModel):
    id: UUID
    hardware_id: str | None
    gpu_hardware_id: str | None = None
    machine_hwid_reset_pending: bool = False
    hardware_id_reset_at: datetime | None = None
    registered_at: datetime


class MembershipLicenseAdjustment(BaseModel):
    id: UUID
    type: Literal["license"]
    occurred_at: datetime
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    license_id: UUID


class MembershipBulkAdjustment(BaseModel):
    id: UUID
    type: Literal["bulk"]
    occurred_at: datetime
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    adjustment_delta_minutes: int | None
    set_lifetime: bool
    remove_lifetime: bool
    reason: str | None


class MembershipLicenseDeletedAdjustment(BaseModel):
    id: UUID
    type: Literal["license_deleted"]
    occurred_at: datetime
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    license_id: UUID
    license_limited_to_minutes: int | None


class MembershipAdminApiAdjustment(BaseModel):
    id: UUID
    type: Literal["admin_api"]
    occurred_at: datetime
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    adjustment_delta_minutes: int


MembershipAdjustment = (
    MembershipLicenseAdjustment
    | MembershipBulkAdjustment
    | MembershipLicenseDeletedAdjustment
    | MembershipAdminApiAdjustment
)


class Membership(BaseModel):
    application_id: UUID
    user_id: UUID
    active_until: datetime | None
    is_lifetime: bool
    is_active: bool
    is_frozen: bool
    frozen_at: datetime | None
    frozen_by_license_id: UUID | None
    remaining_seconds: int | None
    adjustments: list[MembershipAdjustment]


class User(BaseModel):
    application_id: UUID
    id: UUID
    credential_type: str
    username: str
    allowed_number_of_devices: int | None
    allowed_number_of_simultaneous_sessions: int | None
    registered_devices: list[Device]
    membership: Membership


@router.get("/user/{username_or_license_code}", status_code=200)
async def get_user(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    username_or_license_code: str,
) -> User:
    user = views.admin.get_user_by_username_or_license_code(
        authenticated_application.id,
        username_or_license_code,
        uow,
    )

    if not user:
        raise HTTPException(status_code=404)

    return user


class License(BaseModel):
    application_id: UUID
    id: UUID
    code: str
    is_credentials_license: bool
    limited_to_minutes: int | None
    activated_by_user_id: UUID | None
    active_until: datetime | None
    is_lifetime: bool | None
    is_frozen: bool
    frozen_at: datetime | None
    remaining_seconds: int | None


@router.get("/license/{code}", status_code=200)
async def get_license(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    code: str,
) -> License:
    license = views.admin.get_license_by_code(
        authenticated_application.id,
        code,
        uow,
    )

    if not license:
        raise HTTPException(status_code=404)

    return license


def _raise_license_freeze_error(error):
    if isinstance(error, service_exceptions.NotFoundException):
        raise HTTPException(status_code=404, detail="License not found")
    if isinstance(error, protection_exceptions.LicenseNotActivated):
        raise HTTPException(status_code=409, detail="License is not activated")
    if isinstance(error, protection_exceptions.MembershipAlreadyFrozen):
        raise HTTPException(status_code=409, detail="License is already frozen")
    if isinstance(error, protection_exceptions.MembershipNotFrozen):
        raise HTTPException(status_code=409, detail="License is not frozen")
    if isinstance(error, protection_exceptions.MembershipFrozenByAnotherLicense):
        raise HTTPException(
            status_code=409,
            detail="This membership was frozen by another license",
        )
    if isinstance(error, protection_exceptions.InactiveMembership):
        raise HTTPException(
            status_code=409,
            detail="Expired licenses cannot be frozen",
        )
    raise error


def _set_license_frozen(
    executor,
    uow,
    application_id,
    code,
    frozen,
):
    license_data = views.admin.get_license_by_code(application_id, code, uow)
    if not license_data:
        raise HTTPException(status_code=404, detail="License not found")
    command_type = commands.FreezeLicense if frozen else commands.UnfreezeLicense
    try:
        executor.handle(
            command_type(
                application_id=application_id,
                license_id=license_data["id"],
            )
        )
    except (
        service_exceptions.NotFoundException,
        protection_exceptions.LicenseNotActivated,
        protection_exceptions.MembershipAlreadyFrozen,
        protection_exceptions.MembershipNotFrozen,
        protection_exceptions.MembershipFrozenByAnotherLicense,
        protection_exceptions.InactiveMembership,
    ) as error:
        _raise_license_freeze_error(error)
    return views.admin.get_license_by_code(application_id, code, uow)


@router.post("/license/{code}/freeze", status_code=200)
async def freeze_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    code: str,
) -> License:
    return _set_license_frozen(
        executor,
        uow,
        authenticated_application.id,
        code,
        True,
    )


@router.post("/license/{code}/unfreeze", status_code=200)
async def unfreeze_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    code: str,
) -> License:
    return _set_license_frozen(
        executor,
        uow,
        authenticated_application.id,
        code,
        False,
    )


@router.post("/reset-devices", status_code=204)
async def reset_devices(
    executor: Executor,
    authenticated_application: AuthenticatedApplication,
    data: ResetDevicesRequest,
):
    if isinstance(data.credentials, UsernamePasswordCredentials):
        credentials = model.UsernamePasswordCredentials(
            username=data.credentials.username,
            password=data.credentials.password,
        )
    else:
        credentials = model.LicenseCodeCredentials(license_code=data.credentials.code)

    try:
        executor.handle(
            commands.ResetDevices(
                application_id=authenticated_application.id,
                credentials=credentials,
            )
        )
    except service_exceptions.InvalidCredentials:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    except service_exceptions.NotFoundException:
        raise HTTPException(status_code=404, detail="Application not found")


class CheckCredentialsRequest(BaseModel):
    credentials: UsernamePasswordCredentials | LicenseCodeCredentials


class CheckCredentialsMembership(BaseModel):
    active_until: datetime | None
    is_lifetime: bool
    is_active: bool
    is_frozen: bool
    frozen_at: datetime | None
    frozen_by_license_id: UUID | None
    remaining_seconds: int | None


class CheckCredentialsResponse(BaseModel):
    valid: bool
    user_id: UUID | None
    membership: CheckCredentialsMembership | None


@router.post("/check-credentials", status_code=200)
async def check_credentials(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    password_hasher: PasswordHasher,
    data: CheckCredentialsRequest,
) -> CheckCredentialsResponse:

    if isinstance(data.credentials, UsernamePasswordCredentials):
        username_or_license_code = data.credentials.username
    else:
        username_or_license_code = data.credentials.code

    user = views.admin.get_user_credentials_for_verification(
        authenticated_application.id,
        username_or_license_code,
        uow,
    )

    if not user:
        return CheckCredentialsResponse(valid=False, user_id=None, membership=None)

    if user["credentials_type"] == "username_password":
        if not password_hasher.check_password(
            data.credentials.password, user["password"]
        ):
            return CheckCredentialsResponse(valid=False, user_id=None, membership=None)

    return CheckCredentialsResponse(
        valid=True,
        user_id=user["id"],
        membership=CheckCredentialsMembership(
            active_until=user["active_until"],
            is_lifetime=user["is_lifetime"],
            is_active=user["membership_is_active"],
            is_frozen=user["membership_is_frozen"],
            frozen_at=user["frozen_at"],
            frozen_by_license_id=user["frozen_by_license_id"],
            remaining_seconds=user["membership_remaining_seconds"],
        ),
    )


class AdjustUserMembershipTimeRequest(BaseModel):
    user_id: UUID
    minutes: int
    action: Literal["add", "remove"]


@router.post("/adjust-membership-time", status_code=200)
async def adjust_user_membership_time(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: AdjustUserMembershipTimeRequest,
) -> User:
    delta = data.minutes if data.action == "add" else -data.minutes

    try:
        executor.handle(
            commands.AdminApiAdjustUserMembershipTime(
                application_id=authenticated_application.id,
                user_id=data.user_id,
                adjustment_delta_minutes=delta,
            )
        )
    except service_exceptions.NotFoundException:
        raise HTTPException(status_code=404, detail="User not found")
    except protection_exceptions.NoUpgradePossible:
        raise HTTPException(
            status_code=409,
            detail="Cannot adjust time for a lifetime membership",
        )
    except protection_exceptions.LicenseGateAdjustmentNotAllowed:
        raise HTTPException(
            status_code=409,
            detail="Only active memberships can receive time while the application gate is frozen",
        )

    user = views.admin.get_user_by_id(authenticated_application.id, data.user_id, uow)

    return user


class ActiveUser(BaseModel):
    id: UUID
    username: str
    active_until: datetime | None


@router.get("/active-users", status_code=200)
async def get_active_users(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
) -> list[ActiveUser]:

    users = views.admin.get_active_users(
        authenticated_application.id,
        uow,
    )

    return users
