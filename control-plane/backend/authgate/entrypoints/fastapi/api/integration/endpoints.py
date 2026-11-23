import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Literal, Never
from uuid import UUID, uuid4
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import text
from authgate import config, views
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as domain_exceptions
from authgate.domain.protection import model
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    FileCrypto,
    FileStorage,
    PasswordHasher,
    SqlAlchemyUnitOfWork,
)
from authgate.entrypoints.fastapi.downloads import attachment_headers
from authgate.monitoring import emit_request_event
from authgate.service_layer import exceptions as service_exceptions
from . import errors
from .dependencies import (
    AuthenticatedApplication,
    CheckAnonymousIpBan,
    OptionalAuthenticatedUser,
    RecordIpAddress,
    RequiredAuthenticatedUser,
    extract_ip_address,
)

DEVICE_AUTHENTICATION_REQUIRED_MESSAGE = "Device authentication required"
USERNAME_ALREADY_TAKEN_MESSAGE = "This username is already taken"
EMAIL_ALREADY_TAKEN_MESSAGE = "This email is already taken"
LICENSE_CODE_INVALID_MESSAGE = "The license code you entered is invalid"
LICENSE_ALREADY_ACTIVATED_MESSAGE = "This license has already been activated"
NO_UPGRADE_POSSIBLE_MESSAGE = (
    "No upgrade possible. You already have a lifetime membership"
)
INVALID_CREDENTIALS_MESSAGE = "Invalid username or password"
LICENSE_CANNOT_CREATE_USER_MESSAGE = (
    "This license is not a credentials license and cannot be used for sign up"
)
LICENSE_ONLY_AUTH_MESSAGE = (
    "Password-based client authentication is disabled. Use a license key."
)
USERNAME_FIELD = Field(min_length=1, max_length=255)
PASSWORD_FIELD = Field(min_length=1, max_length=255)
EMAIL_FIELD = Field(default=None, max_length=255)
LICENSE_CODE_FIELD = Field(min_length=1, max_length=64)
OPTIONAL_LICENSE_CODE_FIELD = Field(default=None, max_length=64)
HARDWARE_ID_FIELD = Field(default=None, max_length=255)
GPU_HARDWARE_ID_FIELD = Field(default=None, max_length=255)


def _is_safe_display_text(
    value: str,
    minimum_characters: int,
    maximum_characters: int,
    allow_line_breaks: bool,
) -> bool:
    if not isinstance(value, str):
        return False
    characters = 0
    for character in value:
        code_point = ord(character)
        if (
            (
                code_point < 0x20
                and not (allow_line_breaks and code_point in (0x09, 0x0A, 0x0D))
            )
            or 0x7F <= code_point <= 0x9F
            or 0xD800 <= code_point <= 0xDFFF
            or 0x200B <= code_point <= 0x200F
            or (not allow_line_breaks and code_point in (0x2028, 0x2029))
            or 0x202A <= code_point <= 0x202E
            or 0x2066 <= code_point <= 0x2069
            or code_point == 0xFEFF
        ):
            return False
        characters += 1
        if characters > maximum_characters:
            return False
    return characters >= minimum_characters


def _is_valid_user_variable_name(value: str) -> bool:
    return (
        _is_safe_display_text(value, 1, 64, False)
        and len(value.encode("utf-8")) <= 256
        and value not in (".", "..")
        and "/" not in value
        and "\\" not in value
    )


def _is_valid_user_variable_value(value: str) -> bool:
    return (
        isinstance(value, str)
        and len(value.encode("utf-8")) <= 4096
        and (value == "" or _is_safe_display_text(value, 1, 4096, True))
    )


class Membership(BaseModel):
    is_active: bool
    is_lifetime: bool
    active_until: datetime | None
    is_frozen: bool
    frozen_at: datetime | None
    frozen_by_license_id: UUID | None
    remaining_seconds: int | None


class User(BaseModel):
    id: UUID
    username: str
    membership: Membership


class Variable(BaseModel):
    name: str
    value: str


class File(BaseModel):
    id: UUID
    name: str
    mime_type: str
    is_encrypted: bool


class V2ContextFileContent(BaseModel):
    success: bool
    file_id: UUID
    name: str
    mime_type: str
    size_bytes: int
    sha256: str
    data: str


class Application(BaseModel):
    id: UUID
    name: str
    variables: list[Variable]
    files: list[File]


class AppContext(BaseModel):
    application: Application
    user: User | None

    server_time: datetime


class SignUpWithUsernamePasswordRequest(BaseModel):
    username: str = USERNAME_FIELD
    password: str = PASSWORD_FIELD
    email: str | None = EMAIL_FIELD
    license_code: str | None = OPTIONAL_LICENSE_CODE_FIELD
    hardware_id: str | None = HARDWARE_ID_FIELD
    gpu_hardware_id: str | None = GPU_HARDWARE_ID_FIELD


class SignUpWithLicenseCodeRequest(BaseModel):
    code: str = LICENSE_CODE_FIELD
    hardware_id: str | None = HARDWARE_ID_FIELD
    gpu_hardware_id: str | None = GPU_HARDWARE_ID_FIELD


class ActivateLicenseRequest(BaseModel):
    code: str = LICENSE_CODE_FIELD
    username: str = USERNAME_FIELD
    password: str = PASSWORD_FIELD


class UsernamePasswordCredentials(BaseModel):
    username: str = USERNAME_FIELD
    password: str = PASSWORD_FIELD


class EmailPasswordCredentials(BaseModel):
    email: str = Field(min_length=1, max_length=255)
    password: str = PASSWORD_FIELD


class LicenseCodeCredentials(BaseModel):
    code: str = LICENSE_CODE_FIELD


class LoginRequest(BaseModel):
    credentials: LicenseCodeCredentials
    hardware_id: str | None = HARDWARE_ID_FIELD
    gpu_hardware_id: str | None = GPU_HARDWARE_ID_FIELD


class SessionToken(BaseModel):
    session_token: str


class UpgradeLegacyDeviceIdentityRequest(BaseModel):
    legacy_hardware_id: str = Field(pattern=r"^hw_[a-f0-9]{64}$")
    legacy_gpu_hardware_id: str = Field(pattern=r"^gpu_[a-f0-9]{64}$")
    hardware_id: str = Field(pattern=r"^hw2_[a-f0-9]{64}$")
    gpu_hardware_id: str = Field(pattern=r"^gpu2_[a-f0-9]{64}$")


class UpgradeV2DeviceIdentityRequest(BaseModel):
    previous_hardware_id: str = Field(pattern=r"^hw2_[a-f0-9]{64}$")
    hardware_id: str = Field(pattern=r"^hw2_[a-f0-9]{64}$")
    gpu_hardware_id: str = Field(pattern=r"^gpu2_[a-f0-9]{64}$")


class UpgradeLegacyDeviceIdentityResponse(BaseModel):
    success: bool
    migrated: bool
    device_id: UUID


class MembershipLicenseAdjustment(BaseModel):
    id: UUID
    occurred_at: datetime
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    license_id: UUID
    type: Literal["license"]


class ChangeUsernameRequest(BaseModel):
    new_username: str = USERNAME_FIELD
    password: str = PASSWORD_FIELD


class ForgotPasswordRequest(BaseModel):
    username_or_email: str = Field(min_length=1, max_length=255)


class ForgotPasswordResponse(BaseModel):
    ok: bool
    reset_token: str | None
    expires_at: datetime | None


class ResetPasswordRequest(BaseModel):
    username_or_email: str = Field(min_length=1, max_length=255)
    reset_token: str = Field(min_length=32, max_length=128)
    new_password: str = PASSWORD_FIELD


class BlacklistCheckRequest(BaseModel):
    hardware_id: str | None = HARDWARE_ID_FIELD
    gpu_hardware_id: str | None = GPU_HARDWARE_ID_FIELD
    username: str | None = Field(default=None, max_length=255)
    license_code: str | None = OPTIONAL_LICENSE_CODE_FIELD


class BlacklistCheckResponse(BaseModel):
    blocked: bool
    matches: list[str]


class OnlineUser(BaseModel):
    id: UUID
    username: str
    active_until: datetime | None


router = APIRouter()


def _normalize_email(email: str | None) -> str | None:
    if not email:
        return None
    return email.strip().lower() or None


def _is_email_taken(
    application_id: UUID, email: str, uow: SqlAlchemyUnitOfWork
) -> bool:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT 1
                    FROM "user"
                    WHERE application_id = :application_id
                      AND lower(email) = :email
                      AND is_deleted = false
                    LIMIT 1
                    """),
                {"application_id": application_id, "email": email},
            )
            .mappings()
            .one_or_none()
        )
    return bool(row)


def _get_username_by_email(
    application_id: UUID, email: str, uow: SqlAlchemyUnitOfWork
) -> str | None:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT username
                    FROM "user"
                    WHERE application_id = :application_id
                      AND lower(email) = :email
                      AND credentials_type = 'username_password'
                      AND is_deleted = false
                    LIMIT 1
                    """),
                {"application_id": application_id, "email": email},
            )
            .mappings()
            .one_or_none()
        )
    return row["username"] if row else None


def _raise_license_only_auth_disabled() -> None:
    raise HTTPException(status_code=410, detail=LICENSE_ONLY_AUTH_MESSAGE)


@router.post("/auth/login", status_code=200)
async def auth_login(
    authenticated_application: AuthenticatedApplication,
    data: LoginRequest,
    executor: Executor,
    request: Request,
) -> SessionToken:
    credentials = model.LicenseCodeCredentials(license_code=data.credentials.code)

    user_agent = request.headers.get("user-agent")
    ip_address = extract_ip_address(request)

    def record_outcome(
        code: str,
        message: str,
        severity: Literal["info", "warning", "critical"],
        status_code: int,
    ) -> None:
        emit_request_event(
            request,
            event_type=(
                "license_login_succeeded"
                if severity == "info"
                else "license_login_rejected"
            ),
            code=code,
            message=message,
            severity=severity,
            application_id=str(authenticated_application.id),
            license_code=data.credentials.code,
            hardware_id=data.hardware_id,
            gpu_hardware_id=data.gpu_hardware_id,
            metadata={
                "auth_method": "license_token",
                "status_code": status_code,
            },
        )

    def reject(exception: HTTPException, code: str, message: str) -> Never:
        record_outcome(code, message, "warning", exception.status_code)
        raise exception

    def perform_login():
        return executor.handle(
            commands.Login(
                application_id=authenticated_application.id,
                credentials=credentials,
                duration_in_seconds=config.SESSION_EXPIRY_SECONDS,
                ip_address=ip_address,
                user_agent=user_agent,
                auth_method=model.AuthMethod.TOKEN_AUTH,
                hardware_id=data.hardware_id,
                gpu_hardware_id=data.gpu_hardware_id,
            )
        )

    try:
        result = perform_login()
    except service_exceptions.InvalidCredentials:
        try:
            sign_up_status, _ = executor.handle(
                commands.SignUpWithLicenseCode(
                    application_id=authenticated_application.id,
                    code=data.credentials.code,
                    ip_address=ip_address,
                    hardware_id=data.hardware_id,
                    gpu_hardware_id=data.gpu_hardware_id,
                )
            )
        except service_exceptions.LicenseCodeInvalid:
            reject(
                errors.error_401_license_not_found(),
                "license_not_found",
                "License login failed because the license was not found.",
            )
        except domain_exceptions.FrozenMembership:
            reject(
                errors.error_403_license_frozen(
                    "Application license access is temporarily frozen"
                ),
                "license_frozen",
                "License login was rejected because application access is frozen.",
            )
        except (
            service_exceptions.InvalidCredentials,
            domain_exceptions.LicenseAlreadyActivated,
            domain_exceptions.LicenseCannotCreateUser,
        ):
            reject(
                HTTPException(status_code=401, detail="Authentication failed"),
                "authentication_failed",
                "License login failed during account activation.",
            )

        if sign_up_status == "banned":
            reject(
                errors.error_403_banned(),
                "license_banned",
                "License login was rejected because access is banned.",
            )

        try:
            result = perform_login()
        except service_exceptions.InvalidCredentials:
            reject(
                HTTPException(status_code=401, detail="Authentication failed"),
                "authentication_failed",
                "License login failed after license activation.",
            )
        except (
            domain_exceptions.DeviceAuthenticationRequired,
            domain_exceptions.MaximumNumberOfDevicesReached,
        ):
            reject(
                errors.error_401_hwid_mismatch(),
                "hwid_mismatch",
                "License login was rejected due to a machine HWID mismatch.",
            )
        except domain_exceptions.MaximumNumberOfSimultaneousSessionsReached:
            reject(
                errors.error_401_session_limit_reached(),
                "session_limit_reached",
                "License login exceeded the simultaneous session limit.",
            )
        except domain_exceptions.InactiveMembership:
            reject(
                errors.error_403_inactive_membership(),
                "inactive_membership",
                "License login was rejected because the membership is inactive.",
            )
        except domain_exceptions.FrozenMembership:
            reject(
                errors.error_403_license_frozen(),
                "license_frozen",
                "License login was rejected because the license is frozen.",
            )
        except domain_exceptions.GpuHardwareIdMismatch:
            reject(
                errors.error_401_gpu_hwid_mismatch(),
                "gpu_hwid_mismatch",
                "License login was rejected due to a GPU HWID mismatch.",
            )
    except (
        domain_exceptions.DeviceAuthenticationRequired,
        domain_exceptions.MaximumNumberOfDevicesReached,
    ):
        reject(
            errors.error_401_hwid_mismatch(),
            "hwid_mismatch",
            "License login was rejected due to a machine HWID mismatch.",
        )
    except domain_exceptions.MaximumNumberOfSimultaneousSessionsReached:
        reject(
            errors.error_401_session_limit_reached(),
            "session_limit_reached",
            "License login exceeded the simultaneous session limit.",
        )
    except domain_exceptions.InactiveMembership:
        reject(
            errors.error_403_inactive_membership(),
            "inactive_membership",
            "License login was rejected because the membership is inactive.",
        )
    except domain_exceptions.FrozenMembership:
        reject(
            errors.error_403_license_frozen(),
            "license_frozen",
            "License login was rejected because the license is frozen.",
        )
    except domain_exceptions.BannedLicense:
        reject(
            errors.error_403_banned(),
            "license_banned",
            "License login was rejected because access is banned.",
        )
    except domain_exceptions.GpuHardwareIdMismatch:
        reject(
            errors.error_401_gpu_hwid_mismatch(),
            "gpu_hwid_mismatch",
            "License login was rejected due to a GPU HWID mismatch.",
        )

    status, session_token = result
    if status == "banned":
        reject(
            errors.error_403_banned(),
            "license_banned",
            "License login was rejected because access is banned.",
        )

    record_outcome(
        "license_login_succeeded",
        "License login succeeded and a core session was issued.",
        "info",
        200,
    )

    return SessionToken(session_token=session_token)


@router.post("/auth/upgrade_legacy_device_identity", status_code=200)
async def upgrade_legacy_device_identity(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    data: UpgradeLegacyDeviceIdentityRequest,
) -> UpgradeLegacyDeviceIdentityResponse:
    if not config.V2_CONTROL_PLANE_ENABLED:
        raise HTTPException(status_code=404, detail="Not found")
    if authenticated_user.device_id is None:
        raise HTTPException(status_code=409, detail="No device-bound session")
    if authenticated_user.auth_method != model.AuthMethod.TOKEN_AUTH:
        raise HTTPException(status_code=409, detail="Token-authenticated session required")

    with uow:
        device = (
            uow.session.execute(
                text("""
                    SELECT id, hardware_id, gpu_hardware_id
                    FROM device
                    WHERE id = :device_id
                      AND user_id = :user_id
                      AND application_id = :application_id
                    FOR UPDATE
                    """),
                {
                    "device_id": authenticated_user.device_id,
                    "user_id": authenticated_user.user_id,
                    "application_id": authenticated_application.id,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not device:
            raise HTTPException(status_code=409, detail="Device binding unavailable")

        if (
            device["hardware_id"] == data.hardware_id
            and device["gpu_hardware_id"] == data.gpu_hardware_id
        ):
            return UpgradeLegacyDeviceIdentityResponse(
                success=True,
                migrated=False,
                device_id=device["id"],
            )

        current_hardware_id = device["hardware_id"] or ""
        current_gpu_hardware_id = device["gpu_hardware_id"] or ""
        if (
            not current_hardware_id.startswith("hw_")
            or not secrets.compare_digest(
                current_hardware_id,
                data.legacy_hardware_id,
            )
        ):
            raise HTTPException(
                status_code=409,
                detail="Legacy device identity does not match the authenticated session",
            )
        legacy_gpu_matches = bool(
            current_gpu_hardware_id
            and secrets.compare_digest(
                current_gpu_hardware_id,
                data.legacy_gpu_hardware_id,
            )
        )
        legacy_gpu_compatible = (
            not current_gpu_hardware_id
            or (
                current_gpu_hardware_id.startswith("gpu_")
                and data.legacy_gpu_hardware_id.startswith("gpu_")
            )
        )
        if not legacy_gpu_compatible:
            raise HTTPException(
                status_code=409,
                detail="Legacy GPU identity is not eligible for V2 migration",
            )

        collision = uow.session.execute(
            text("""
                SELECT 1
                FROM device
                WHERE application_id = :application_id
                  AND user_id = :user_id
                  AND id != :device_id
                  AND hardware_id = :hardware_id
                LIMIT 1
                """),
            {
                "application_id": authenticated_application.id,
                "user_id": authenticated_user.user_id,
                "device_id": device["id"],
                "hardware_id": data.hardware_id,
            },
        ).first()
        if collision:
            raise HTTPException(
                status_code=409,
                detail="V2 device identity is already registered",
            )

        uow.session.execute(
            text("""
                UPDATE device
                SET hardware_id = :hardware_id,
                    gpu_hardware_id = :gpu_hardware_id,
                    hardware_id_reset_at = NULL
                WHERE id = :device_id
                  AND user_id = :user_id
                  AND application_id = :application_id
                """),
            {
                "hardware_id": data.hardware_id,
                "gpu_hardware_id": data.gpu_hardware_id,
                "device_id": device["id"],
                "user_id": authenticated_user.user_id,
                "application_id": authenticated_application.id,
            },
        )
        uow.session.execute(
            text("""
                INSERT INTO audit_log (
                    id, application_id, actor_type, actor_id, action,
                    target_type, target_id, metadata, ip_address
                )
                VALUES (
                    :audit_id, :application_id, 'v2_gateway', :actor_id,
                    'v2.device_identity.upgrade', 'device', :device_id,
                    jsonb_build_object(
                        'legacy_hardware_sha256',
                            CAST(:legacy_hardware_sha256 AS text),
                        'legacy_gpu_sha256',
                            CAST(:legacy_gpu_sha256 AS text),
                        'legacy_gpu_exact_match',
                            CAST(:legacy_gpu_exact_match AS boolean),
                        'v2_hardware_sha256',
                            CAST(:v2_hardware_sha256 AS text),
                        'v2_gpu_sha256',
                            CAST(:v2_gpu_sha256 AS text)
                    ),
                    :ip_address
                )
                """),
            {
                "audit_id": uuid4(),
                "application_id": authenticated_application.id,
                "actor_id": str(authenticated_user.user_id),
                "device_id": device["id"],
                "legacy_hardware_sha256": hashlib.sha256(
                    current_hardware_id.encode("utf-8")
                ).hexdigest(),
                "legacy_gpu_sha256": (
                    hashlib.sha256(
                        current_gpu_hardware_id.encode("utf-8")
                    ).hexdigest()
                    if current_gpu_hardware_id
                    else None
                ),
                "legacy_gpu_exact_match": legacy_gpu_matches,
                "v2_hardware_sha256": hashlib.sha256(
                    data.hardware_id.encode("utf-8")
                ).hexdigest(),
                "v2_gpu_sha256": hashlib.sha256(
                    data.gpu_hardware_id.encode("utf-8")
                ).hexdigest(),
                "ip_address": extract_ip_address(request),
            },
        )
        uow.commit()

    emit_request_event(
        request,
        event_type="device_identity_upgraded",
        code="v2_device_identity_upgraded",
        message="A session-proven legacy device identity was upgraded to V2.",
        severity="info",
        application_id=str(authenticated_application.id),
        hardware_id=data.hardware_id,
        gpu_hardware_id=data.gpu_hardware_id,
        metadata={
            "device_id": str(authenticated_user.device_id),
            "legacy_gpu_exact_match": legacy_gpu_matches,
        },
    )
    return UpgradeLegacyDeviceIdentityResponse(
        success=True,
        migrated=True,
        device_id=authenticated_user.device_id,
    )


@router.post("/auth/upgrade_v2_device_identity", status_code=200)
async def upgrade_v2_device_identity(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    data: UpgradeV2DeviceIdentityRequest,
) -> UpgradeLegacyDeviceIdentityResponse:
    if not config.V2_CONTROL_PLANE_ENABLED:
        raise HTTPException(status_code=404, detail="Not found")
    if authenticated_user.device_id is None:
        raise HTTPException(status_code=409, detail="No device-bound session")
    if authenticated_user.auth_method != model.AuthMethod.TOKEN_AUTH:
        raise HTTPException(status_code=409, detail="Token-authenticated session required")

    with uow:
        device = (
            uow.session.execute(
                text("""
                    SELECT id, hardware_id, gpu_hardware_id
                    FROM device
                    WHERE id = :device_id
                      AND user_id = :user_id
                      AND application_id = :application_id
                    FOR UPDATE
                    """),
                {
                    "device_id": authenticated_user.device_id,
                    "user_id": authenticated_user.user_id,
                    "application_id": authenticated_application.id,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not device:
            raise HTTPException(status_code=409, detail="Device binding unavailable")

        current_hardware_id = device["hardware_id"] or ""
        current_gpu_hardware_id = device["gpu_hardware_id"] or ""
        if (
            secrets.compare_digest(current_hardware_id, data.hardware_id)
            and secrets.compare_digest(
                current_gpu_hardware_id, data.gpu_hardware_id
            )
        ):
            return UpgradeLegacyDeviceIdentityResponse(
                success=True,
                migrated=False,
                device_id=device["id"],
            )
        if not secrets.compare_digest(
            current_hardware_id, data.previous_hardware_id
        ):
            raise HTTPException(
                status_code=409,
                detail="Current V2 device identity does not match the authenticated session",
            )
        if not secrets.compare_digest(
            current_gpu_hardware_id, data.gpu_hardware_id
        ):
            raise HTTPException(
                status_code=409,
                detail="GPU identity does not match the authenticated session",
            )

        collision = uow.session.execute(
            text("""
                SELECT 1
                FROM device
                WHERE application_id = :application_id
                  AND user_id = :user_id
                  AND id != :device_id
                  AND hardware_id = :hardware_id
                LIMIT 1
                """),
            {
                "application_id": authenticated_application.id,
                "user_id": authenticated_user.user_id,
                "device_id": device["id"],
                "hardware_id": data.hardware_id,
            },
        ).first()
        if collision:
            raise HTTPException(
                status_code=409,
                detail="Canonical V2 device identity is already registered",
            )

        uow.session.execute(
            text("""
                UPDATE device
                SET hardware_id = :hardware_id,
                    hardware_id_reset_at = NULL
                WHERE id = :device_id
                  AND user_id = :user_id
                  AND application_id = :application_id
                """),
            {
                "hardware_id": data.hardware_id,
                "device_id": device["id"],
                "user_id": authenticated_user.user_id,
                "application_id": authenticated_application.id,
            },
        )
        uow.session.execute(
            text("""
                INSERT INTO audit_log (
                    id, application_id, actor_type, actor_id, action,
                    target_type, target_id, metadata, ip_address
                )
                VALUES (
                    :audit_id, :application_id, 'v2_gateway', :actor_id,
                    'v2.device_identity.canonicalize', 'device', :device_id,
                    jsonb_build_object(
                        'previous_hardware_sha256',
                            CAST(:previous_hardware_sha256 AS text),
                        'canonical_hardware_sha256',
                            CAST(:canonical_hardware_sha256 AS text),
                        'gpu_sha256', CAST(:gpu_sha256 AS text),
                        'identity_scheme', 'cpu_smbios_v1'
                    ),
                    :ip_address
                )
                """),
            {
                "audit_id": uuid4(),
                "application_id": authenticated_application.id,
                "actor_id": str(authenticated_user.user_id),
                "device_id": device["id"],
                "previous_hardware_sha256": hashlib.sha256(
                    current_hardware_id.encode("utf-8")
                ).hexdigest(),
                "canonical_hardware_sha256": hashlib.sha256(
                    data.hardware_id.encode("utf-8")
                ).hexdigest(),
                "gpu_sha256": hashlib.sha256(
                    current_gpu_hardware_id.encode("utf-8")
                ).hexdigest(),
                "ip_address": extract_ip_address(request),
            },
        )
        uow.commit()

    emit_request_event(
        request,
        event_type="device_identity_upgraded",
        code="v2_device_identity_canonicalized",
        message="A session-proven V2 device identity was migrated to CPU and SMBIOS binding.",
        severity="info",
        application_id=str(authenticated_application.id),
        hardware_id=data.hardware_id,
        gpu_hardware_id=data.gpu_hardware_id,
        metadata={
            "device_id": str(authenticated_user.device_id),
            "identity_scheme": "cpu_smbios_v1",
        },
    )
    return UpgradeLegacyDeviceIdentityResponse(
        success=True,
        migrated=True,
        device_id=authenticated_user.device_id,
    )


@router.get("/app_context", status_code=200)
async def get_app_context(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: OptionalAuthenticatedUser,
    _record_ip: RecordIpAddress,
    _check_ip_ban: CheckAnonymousIpBan,
) -> AppContext:
    if authenticated_user:
        user = views.integration.get_user(
            authenticated_application.id,
            authenticated_user.user_id,
            uow,
        )
        only_public_variables = False
        only_public_files = False
    else:
        user = None
        only_public_variables = True
        only_public_files = True

    application = views.integration.get_application(
        authenticated_application.id,
        only_public_variables,
        only_public_files,
        uow,
    )

    return {
        "application": application,
        "user": user,
        "server_time": datetime.now(UTC),
    }


@router.get("/auth/session", status_code=200)
async def check_session(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
) -> dict:
    return {
        "valid": True,
        "user": views.integration.get_user(
            authenticated_application.id,
            authenticated_user.user_id,
            uow,
        ),
        "server_time": datetime.now(UTC),
    }


@router.post("/auth/session/rotate", status_code=200)
async def rotate_session(
    executor: Executor,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
) -> SessionToken:
    try:
        session_token = executor.handle(
            commands.RotateSession(
                application_id=authenticated_application.id,
                session_token=authenticated_user.session_token,
                duration_in_seconds=config.SESSION_EXPIRY_SECONDS,
            )
        )
    except domain_exceptions.BannedLicense:
        raise errors.error_403_banned()
    except (domain_exceptions.InvalidSessionToken, domain_exceptions.SessionExpired):
        raise HTTPException(401, "Invalid or expired session token")
    return SessionToken(session_token=session_token)


@router.post("/auth/presence/offline", status_code=200)
async def mark_session_offline(
    uow: SqlAlchemyUnitOfWork,
    authenticated_user: RequiredAuthenticatedUser,
) -> dict:
    disconnected_at = datetime.now(UTC)
    with uow:
        disconnected = uow.sessions.disconnect_presence(
            authenticated_user.session_token,
            disconnected_at,
        )
    if not disconnected:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    return {
        "success": True,
        "presence_status": "offline",
        "disconnected_at": disconnected_at,
    }


@router.post("/sign_up", status_code=200)
async def sign_up(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    sign_up_data: SignUpWithUsernamePasswordRequest,
    request: Request,
) -> User:
    _raise_license_only_auth_disabled()
    email = _normalize_email(sign_up_data.email)
    if views.common.is_username_taken(
        authenticated_application.id, sign_up_data.username, uow
    ):
        raise RequestValidationError(
            [{"loc": ["body", "username"], "msg": USERNAME_ALREADY_TAKEN_MESSAGE}]
        )
    if email and _is_email_taken(authenticated_application.id, email, uow):
        raise RequestValidationError(
            [{"loc": ["body", "email"], "msg": EMAIL_ALREADY_TAKEN_MESSAGE}]
        )
    if sign_up_data.license_code:
        with uow:
            license_row = (
                uow.session.execute(
                    text("""
                        SELECT activated, is_banned, frozen_at
                        FROM license
                        WHERE application_id = :application_id
                          AND code = :code
                          AND is_deleted = false
                        """),
                    {
                        "application_id": authenticated_application.id,
                        "code": sign_up_data.license_code,
                    },
                )
                .mappings()
                .one_or_none()
            )
        if not license_row or license_row["is_banned"]:
            raise RequestValidationError(
                [{"loc": ["body", "license_code"], "msg": LICENSE_CODE_INVALID_MESSAGE}]
            )
        if license_row["frozen_at"] is not None:
            raise errors.error_403_license_frozen()
        if license_row["activated"]:
            raise RequestValidationError(
                [
                    {
                        "loc": ["body", "license_code"],
                        "msg": LICENSE_ALREADY_ACTIVATED_MESSAGE,
                    }
                ]
            )

    try:
        status, result = executor.handle(
            commands.SignUpWithUsernamePassword(
                application_id=authenticated_application.id,
                username=sign_up_data.username,
                password=sign_up_data.password,
                email=email,
                ip_address=extract_ip_address(request),
                hardware_id=sign_up_data.hardware_id,
                gpu_hardware_id=sign_up_data.gpu_hardware_id,
            ),
        )
    except service_exceptions.InvalidCredentials:
        raise RequestValidationError(
            [
                {
                    "loc": ["body", "hardware_id"],
                    "msg": DEVICE_AUTHENTICATION_REQUIRED_MESSAGE,
                }
            ]
        )

    if status == "banned":
        raise errors.error_403_banned()

    obj_id, _ = result

    if sign_up_data.license_code:
        try:
            activation_status, _ = executor.handle(
                commands.ActivateLicenseAsUser(
                    application_id=authenticated_application.id,
                    code=sign_up_data.license_code,
                    username=sign_up_data.username,
                    password=sign_up_data.password,
                    ip_address=extract_ip_address(request),
                )
            )
        except service_exceptions.LicenseCodeInvalid:
            raise RequestValidationError(
                [{"loc": ["body", "license_code"], "msg": LICENSE_CODE_INVALID_MESSAGE}]
            )
        except domain_exceptions.LicenseAlreadyActivated:
            raise RequestValidationError(
                [
                    {
                        "loc": ["body", "license_code"],
                        "msg": LICENSE_ALREADY_ACTIVATED_MESSAGE,
                    }
                ]
            )
        except domain_exceptions.NoUpgradePossible:
            raise RequestValidationError(
                [
                    {
                        "loc": ["body", "license_code"],
                        "msg": NO_UPGRADE_POSSIBLE_MESSAGE,
                    }
                ]
            )
        except service_exceptions.InvalidCredentials:
            raise HTTPException(status_code=401, detail="Authentication failed")

        if activation_status == "banned":
            raise errors.error_403_banned()

    return views.integration.get_user(authenticated_application.id, obj_id, uow)


@router.post("/auth/change_username", status_code=200)
async def change_username(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    data: ChangeUsernameRequest,
    password_hasher: PasswordHasher,
    _record_ip: RecordIpAddress,
) -> User:
    _raise_license_only_auth_disabled()
    if views.common.is_username_taken(
        authenticated_application.id, data.new_username, uow
    ):
        raise RequestValidationError(
            [{"loc": ["body", "new_username"], "msg": USERNAME_ALREADY_TAKEN_MESSAGE}]
        )
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT password, credentials_type
                    FROM "user"
                    WHERE application_id = :application_id
                      AND id = :user_id
                      AND is_deleted = false
                    """),
                {
                    "application_id": authenticated_application.id,
                    "user_id": authenticated_user.user_id,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not row or row["credentials_type"] != "username_password":
            raise HTTPException(400, "Username cannot be changed for this account")
        if not password_hasher.check_password(data.password, row["password"]):
            raise HTTPException(401, "Invalid password")
        uow.session.execute(
            text("""
                UPDATE "user"
                SET username = :new_username, updated_at = now()
                WHERE application_id = :application_id AND id = :user_id
                """),
            {
                "application_id": authenticated_application.id,
                "user_id": authenticated_user.user_id,
                "new_username": data.new_username,
            },
        )
        uow.commit()
    return views.integration.get_user(
        authenticated_application.id,
        authenticated_user.user_id,
        uow,
    )


@router.post("/auth/forgot_password", status_code=200)
async def forgot_password(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: ForgotPasswordRequest,
) -> ForgotPasswordResponse:
    _raise_license_only_auth_disabled()
    lookup = data.username_or_email.strip()
    email = _normalize_email(lookup)
    reset_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(reset_token.encode("utf-8")).hexdigest()
    expires_at = datetime.now(UTC) + timedelta(minutes=30)
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT id
                    FROM "user"
                    WHERE application_id = :application_id
                      AND credentials_type = 'username_password'
                      AND is_deleted = false
                      AND (username = :lookup OR lower(email) = :email)
                    LIMIT 1
                    """),
                {
                    "application_id": authenticated_application.id,
                    "lookup": lookup,
                    "email": email,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not row:
            return ForgotPasswordResponse(ok=True, reset_token=None, expires_at=None)
        uow.session.execute(
            text("""
                UPDATE "user"
                SET password_reset_token_hash = :token_hash,
                    password_reset_expires_at = :expires_at,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :user_id
                """),
            {
                "application_id": authenticated_application.id,
                "user_id": row["id"],
                "token_hash": token_hash,
                "expires_at": expires_at,
            },
        )
        uow.commit()
    return ForgotPasswordResponse(
        ok=True,
        reset_token=reset_token if config.ALLOW_PASSWORD_RESET_TOKEN_RESPONSE else None,
        expires_at=expires_at if config.ALLOW_PASSWORD_RESET_TOKEN_RESPONSE else None,
    )


@router.post("/auth/reset_password", status_code=204)
async def reset_password(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: ResetPasswordRequest,
    password_hasher: PasswordHasher,
) -> None:
    _raise_license_only_auth_disabled()
    lookup = data.username_or_email.strip()
    email = _normalize_email(lookup)
    token_hash = hashlib.sha256(data.reset_token.encode("utf-8")).hexdigest()
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE "user"
                SET password = :password,
                    password_reset_token_hash = NULL,
                    password_reset_expires_at = NULL,
                    updated_at = now()
                WHERE application_id = :application_id
                  AND credentials_type = 'username_password'
                  AND is_deleted = false
                  AND (username = :lookup OR lower(email) = :email)
                  AND password_reset_token_hash = :token_hash
                  AND password_reset_expires_at > now()
                """),
            {
                "application_id": authenticated_application.id,
                "lookup": lookup,
                "email": email,
                "token_hash": token_hash,
                "password": password_hasher.get_password_hash(data.new_password),
            },
        )
        if result.rowcount == 0:
            raise HTTPException(400, "Invalid or expired reset token")
        uow.commit()
    return None


@router.post("/auth/check_blacklist", status_code=200)
async def check_blacklist(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: BlacklistCheckRequest,
    request: Request,
) -> BlacklistCheckResponse:
    ip_address = extract_ip_address(request)
    user_id = None
    license_id = None
    with uow:
        if data.username:
            row = (
                uow.session.execute(
                    text("""
                        SELECT id
                        FROM "user"
                        WHERE application_id = :application_id
                          AND username = :username
                          AND is_deleted = false
                        LIMIT 1
                        """),
                    {
                        "application_id": authenticated_application.id,
                        "username": data.username,
                    },
                )
                .mappings()
                .one_or_none()
            )
            user_id = row["id"] if row else None
        if data.license_code:
            row = (
                uow.session.execute(
                    text("""
                        SELECT id
                        FROM license
                        WHERE application_id = :application_id
                          AND code = :code
                          AND is_deleted = false
                        LIMIT 1
                        """),
                    {
                        "application_id": authenticated_application.id,
                        "code": data.license_code,
                    },
                )
                .mappings()
                .one_or_none()
            )
            license_id = row["id"] if row else None
        rows = (
            uow.session.execute(
                text("""
                    SELECT b.type, b.identifier
                    FROM ban b
                    LEFT JOIN LATERAL (
                      SELECT status
                      FROM ban_decision bd
                      WHERE bd.application_id = b.application_id AND bd.ban_id = b.id
                      ORDER BY sequence DESC
                      LIMIT 1
                    ) latest ON true
                    WHERE b.application_id = :application_id
                      AND b.is_deleted = false
                      AND coalesce(latest.status, 'banned') = 'banned'
                      AND (
                        (b.type = 'ip_address' AND b.identifier = :ip_address)
                        OR (b.type = 'hardware_id' AND b.identifier = :hardware_id)
                        OR (b.type = 'user' AND b.identifier = :user_id)
                        OR (b.type = 'license' AND b.identifier = :license_id)
                      )
                    """),
                {
                    "application_id": authenticated_application.id,
                    "ip_address": ip_address,
                    "hardware_id": data.hardware_id,
                    "user_id": str(user_id) if user_id else None,
                    "license_id": str(license_id) if license_id else None,
                },
            )
            .mappings()
            .all()
        )
    matches = [f"{row['type']}:{row['identifier']}" for row in rows]
    return BlacklistCheckResponse(blocked=bool(matches), matches=matches)


@router.get("/online_users", status_code=200)
async def online_users(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
) -> list[OnlineUser]:
    users = views.admin.get_active_users(authenticated_application.id, uow)
    return [OnlineUser(**user) for user in users]


@router.post("/sign_up_with_license_code", status_code=200)
async def sign_up_with_license_code(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: SignUpWithLicenseCodeRequest,
    request: Request,
) -> User:
    try:
        status, result = executor.handle(
            commands.SignUpWithLicenseCode(
                application_id=authenticated_application.id,
                code=data.code,
                ip_address=extract_ip_address(request),
                hardware_id=data.hardware_id,
                gpu_hardware_id=data.gpu_hardware_id,
            )
        )
    except service_exceptions.InvalidCredentials:
        raise RequestValidationError(
            [
                {
                    "loc": ["body", "hardware_id"],
                    "msg": DEVICE_AUTHENTICATION_REQUIRED_MESSAGE,
                }
            ]
        )
    except service_exceptions.LicenseCodeInvalid:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_CODE_INVALID_MESSAGE}]
        )
    except domain_exceptions.LicenseAlreadyActivated:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_ALREADY_ACTIVATED_MESSAGE}]
        )
    except domain_exceptions.LicenseCannotCreateUser:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_CANNOT_CREATE_USER_MESSAGE}]
        )
    except domain_exceptions.FrozenMembership:
        raise errors.error_403_license_frozen(
            "Application license access is temporarily frozen"
        )

    if status == "banned":
        raise errors.error_403_banned()

    user_id, _ = result

    return views.integration.get_user(authenticated_application.id, user_id, uow)


@router.post("/activate_license", status_code=200)
async def activate_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: ActivateLicenseRequest,
    request: Request,
) -> MembershipLicenseAdjustment:
    _raise_license_only_auth_disabled()
    try:
        status, result = executor.handle(
            commands.ActivateLicenseAsUser(
                application_id=authenticated_application.id,
                username=data.username,
                password=data.password,
                code=data.code,
                ip_address=extract_ip_address(request),
            )
        )
    except service_exceptions.LicenseCodeInvalid:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_CODE_INVALID_MESSAGE}]
        )
    except service_exceptions.InvalidCredentials:
        raise RequestValidationError(
            [{"loc": ["body", "username"], "msg": INVALID_CREDENTIALS_MESSAGE}]
        )
    except domain_exceptions.LicenseAlreadyActivated:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_ALREADY_ACTIVATED_MESSAGE}]
        )
    except domain_exceptions.NoUpgradePossible:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": NO_UPGRADE_POSSIBLE_MESSAGE}]
        )
    except domain_exceptions.FrozenMembership:
        raise errors.error_403_license_frozen(
            "Application license access is temporarily frozen"
        )

    if status == "banned":
        raise errors.error_403_banned()

    ext_id, ext_app_id = result

    return views.integration.get_membership_license_adjustment(ext_app_id, ext_id, uow)


def _read_v2_context_file(
    *,
    application_id: UUID,
    file_id: UUID,
    uow: SqlAlchemyUnitOfWork,
    file_storage: FileStorage,
    file_crypto: FileCrypto,
) -> V2ContextFileContent:
    with uow:
        file_obj = uow.files.get(file_id, application_id)
        application = uow.applications.get(application_id)
        if not file_obj or not application:
            raise HTTPException(404, detail="File not found")
        if file_obj.storage_status not in {
            model.StorageStatus.STORED_PLAIN,
            model.StorageStatus.STORED_ENCRYPTED,
        }:
            raise HTTPException(404, detail="File not ready for download")
        if not file_obj.storage_path:
            raise HTTPException(404, detail="File not available for download")
        storage_path = file_obj.storage_path
        storage_status = file_obj.storage_status
        file_name = file_obj.name
        mime_type = file_obj.mime_type
        file_encryption_key = application.keys.files_encryption_key

    stored = bytearray()
    plaintext = bytearray()
    try:
        try:
            stored.extend(file_storage.retrieve(storage_path))
        except (FileNotFoundError, ValueError) as error:
            raise HTTPException(404, detail="File not found in storage") from error
        if len(stored) > config.V2_CLIENT_FILE_MAX_BYTES + 64:
            raise HTTPException(413, detail="File exceeds the V2 download limit")

        if storage_status == model.StorageStatus.STORED_ENCRYPTED:
            try:
                plaintext.extend(
                    file_crypto.decrypt_file(bytes(stored), file_encryption_key)
                )
            except Exception as error:
                raise HTTPException(503, detail="File is temporarily unavailable") from error
        else:
            plaintext = stored
            stored = bytearray()

        if not plaintext or len(plaintext) > config.V2_CLIENT_FILE_MAX_BYTES:
            raise HTTPException(413, detail="File exceeds the V2 download limit")
        digest = hashlib.sha256(plaintext).hexdigest()
        encoded = base64.urlsafe_b64encode(plaintext).rstrip(b"=").decode("ascii")
        return V2ContextFileContent(
            success=True,
            file_id=file_id,
            name=file_name,
            mime_type=mime_type,
            size_bytes=len(plaintext),
            sha256=digest,
            data=encoded,
        )
    finally:
        if stored:
            stored[:] = b"\x00" * len(stored)
        if plaintext:
            plaintext[:] = b"\x00" * len(plaintext)


@router.get(
    "/v2/files/{file_id}/content",
    status_code=200,
    response_model=V2ContextFileContent,
    responses={
        404: {"model": pydantic_models.HTTPExceptionResponse},
        413: {"model": pydantic_models.HTTPExceptionResponse},
        503: {"model": pydantic_models.HTTPExceptionResponse},
    },
)
async def download_v2_context_file(
    request: Request,
    response: Response,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
    _check_ip_ban: CheckAnonymousIpBan,
    file_storage: FileStorage,
    file_crypto: FileCrypto,
    file_id: UUID,
) -> V2ContextFileContent:
    result = _read_v2_context_file(
        application_id=authenticated_application.id,
        file_id=file_id,
        uow=uow,
        file_storage=file_storage,
        file_crypto=file_crypto,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    emit_request_event(
        request,
        event_type="client_file_downloaded",
        code="v2_context_file_downloaded",
        message="An authenticated V2 session downloaded an application file.",
        severity="info",
        application_id=str(authenticated_application.id),
        metadata={
            "file_id": str(result.file_id),
            "size_bytes": result.size_bytes,
            "user_id": str(authenticated_user.user_id),
        },
    )
    return result


@router.get(
    "/files/{file_id}/download",
    status_code=200,
    response_class=StreamingResponse,
    responses={
        200: {"content": {"application/octet-stream": {}}},
        404: {"model": pydantic_models.HTTPExceptionResponse},
    },
)
async def download_file(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: OptionalAuthenticatedUser,
    _record_ip: RecordIpAddress,
    _check_ip_ban: CheckAnonymousIpBan,
    file_storage: FileStorage,
    file_id: UUID,
):

    if authenticated_user:
        only_public_files = False
    else:
        only_public_files = True

    file_data = views.integration.get_file(
        authenticated_application.id, file_id, only_public_files, uow
    )
    if not file_data:
        raise HTTPException(404, detail="File not found")

    if file_data["storage_status"] not in [
        model.StorageStatus.STORED_PLAIN,
        model.StorageStatus.STORED_ENCRYPTED,
    ]:
        raise HTTPException(404, detail="File not ready for download")

    if not file_data["storage_path"]:
        raise HTTPException(404, detail="File not available for download")

    try:
        storage_file_path = file_storage._resolve_storage_path(
            file_data["storage_path"]
        )
    except ValueError:
        raise HTTPException(404, detail="File not found in storage")

    if not storage_file_path.exists():
        raise HTTPException(404, detail="File not found in storage")

    def generate_chunks():
        chunk_size = 8192
        with open(storage_file_path, "rb") as file:
            while chunk := file.read(chunk_size):
                yield chunk

    filename = file_data["original_filename"]
    if file_data["storage_status"] == model.StorageStatus.STORED_ENCRYPTED:
        filename = f"{filename}.enc"

    return StreamingResponse(
        generate_chunks(),
        headers=attachment_headers(filename, file_data["size_bytes"]),
        media_type=file_data["mime_type"],
    )


class UserVariable(BaseModel):
    name: str
    value: str

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not _is_valid_user_variable_name(value):
            raise ValueError("user variable name is invalid")
        return value

    @field_validator("value")
    @classmethod
    def validate_value(cls, value: str) -> str:
        if not _is_valid_user_variable_value(value):
            raise ValueError("user variable value is invalid")
        return value


class SetUserVariableRequest(BaseModel):
    value: str

    @field_validator("value")
    @classmethod
    def validate_value(cls, value: str) -> str:
        if not _is_valid_user_variable_value(value):
            raise ValueError("user variable value is invalid")
        return value


@router.get(
    "/user_variables/{name}",
    status_code=200,
    responses={
        200: {"model": UserVariable},
        404: {"model": pydantic_models.HTTPExceptionResponse},
    },
)
async def get_user_variable(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
    name: str,
) -> UserVariable:

    if not _is_valid_user_variable_name(name):
        raise HTTPException(422, detail="User variable name is invalid")

    user_variable = views.integration.get_user_variable(
        authenticated_application.id,
        authenticated_user.user_id,
        name,
        uow,
    )
    if not user_variable:
        raise HTTPException(404, detail="User variable not found")

    return UserVariable(name=user_variable["name"], value=user_variable["value"])


@router.put(
    "/user_variables/{name}",
    status_code=200,
)
async def set_user_variable(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
    executor: Executor,
    name: str,
    data: SetUserVariableRequest,
) -> UserVariable:

    if not _is_valid_user_variable_name(name):
        raise HTTPException(422, detail="User variable name is invalid")

    executor.handle(
        commands.SetUserVariable(
            application_id=authenticated_application.id,
            user_id=authenticated_user.user_id,
            name=name,
            value=data.value,
        )
    )

    return UserVariable(name=name, value=data.value)


@router.get(
    "/user_variables",
    status_code=200,
)
async def list_user_variables(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
) -> list[UserVariable]:

    user_variables = views.integration.get_user_variables(
        authenticated_application.id,
        authenticated_user.user_id,
        uow,
    )

    return [UserVariable(name=uv["name"], value=uv["value"]) for uv in user_variables]
