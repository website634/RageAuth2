from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, PositiveInt
from sqlalchemy import text

from authgate import config, views
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as protection_exceptions
from authgate.entrypoints.fastapi.api.ui_admin.endpoints import (
    license as license_endpoints,
)
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork
from authgate.entrypoints.fastapi.session_presence import (
    get_user_presence,
    get_users_presence,
)
from authgate.service_layer import exceptions as service_exceptions

from .audit import write_discord_audit
from .session_store import DiscordAdminSession, DiscordBotSessionStore

Snowflake = str
SNOWFLAKE_PATTERN = r"^[0-9]{15,22}$"


class BotContext(BaseModel):
    discord_user_id: Snowflake = Field(pattern=SNOWFLAKE_PATTERN)
    guild_id: Snowflake = Field(pattern=SNOWFLAKE_PATTERN)
    discord_username: str = Field(min_length=1, max_length=100)
    interaction_id: Snowflake | None = Field(default=None, pattern=SNOWFLAKE_PATTERN)


class ChallengeRequest(BotContext):
    pass


class ChallengeResponse(BaseModel):
    approval_url: str
    challenge_token: str
    expires_in_seconds: int


class ChallengeStatusRequest(BotContext):
    challenge_token: str = Field(min_length=32, max_length=128)


class SessionStatusRequest(BotContext):
    pass


class SessionStatusResponse(BaseModel):
    authenticated: bool
    expires_at: datetime | None = None
    selected_application_id: UUID | None = None
    selected_application_name: str | None = None


class ApplicationSummary(BaseModel):
    id: UUID
    name: str
    selected: bool


class SelectApplicationRequest(BotContext):
    application_id: UUID


class GenerateLicensesRequest(BotContext):
    amount: PositiveInt = Field(le=100)
    duration_minutes: PositiveInt | None = None
    is_credentials_license: bool = True
    license_type_id: UUID | None = None
    prefix: str = Field(default="", max_length=32)
    pattern: str = Field(default="XXXX-XXXX-XXXX-XXXX", min_length=1, max_length=64)
    character_set: license_endpoints.LicenseCodeCharacterSet = "upper_alnum"
    note: str | None = Field(default=None, max_length=500)


class GeneratedLicensesResponse(BaseModel):
    codes: list[str]
    duration_minutes: int | None
    application_id: UUID


class LicenseRequest(BotContext):
    code: str = Field(min_length=1, max_length=255)


class LicenseTimeRequest(LicenseRequest):
    minutes: PositiveInt
    action: Literal["add", "remove"]


class DeleteLicenseRequest(LicenseRequest):
    revoke_granted_time: bool = False
    confirm: bool


class LicenseUserInfo(BaseModel):
    id: UUID
    username: str
    active_until: datetime | None
    is_lifetime: bool
    is_active: bool
    is_frozen: bool
    frozen_at: datetime | None
    online: bool
    presence_status: str
    session_last_seen_at: datetime | None
    offline_since: datetime | None
    ip_addresses: list[str]
    last_ip_seen_at: datetime | None


class LicenseInfo(BaseModel):
    id: UUID
    application_id: UUID
    code: str
    duration_minutes: int | None
    is_credentials_license: bool
    is_banned: bool
    note: str | None
    license_type_name: str | None
    activated: bool
    is_frozen: bool
    frozen_at: datetime | None
    hardware_ids: list[str]
    gpu_hardware_ids: list[str]
    user: LicenseUserInfo | None
    remaining_seconds: int | None


class ActiveUser(BaseModel):
    id: UUID
    username: str
    active_until: datetime | None
    online: bool
    last_seen_at: datetime | None


router = APIRouter()


def _store(uow: SqlAlchemyUnitOfWork) -> DiscordBotSessionStore:
    return DiscordBotSessionStore(uow.redis_client)


def _require_session(
    uow: SqlAlchemyUnitOfWork, context: BotContext
) -> DiscordAdminSession:
    session = _store(uow).get_session(context.discord_user_id, context.guild_id)
    if not session:
        raise HTTPException(401, "Run /rageauth login and approve the request first")
    return session


def _selected_application_id(session: DiscordAdminSession) -> UUID:
    if not session.selected_application_id:
        raise HTTPException(409, "No RageAuth application is selected")
    try:
        return UUID(session.selected_application_id)
    except ValueError:
        raise HTTPException(409, "The selected RageAuth application is invalid")


def _application_name(
    uow: SqlAlchemyUnitOfWork, application_id: UUID | str
) -> str | None:
    with uow:
        return uow.session.execute(
            text("SELECT name FROM application WHERE id = :id"),
            {"id": application_id},
        ).scalar_one_or_none()


def _write_audit(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    context: BotContext,
    action: str,
    target_type: str,
    target_id: UUID | str | None,
    metadata: dict | None = None,
) -> None:
    write_discord_audit(
        uow,
        application_id,
        discord_user_id=context.discord_user_id,
        guild_id=context.guild_id,
        discord_username=context.discord_username,
        interaction_id=context.interaction_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        metadata=metadata,
    )


def _get_selected_application(
    uow: SqlAlchemyUnitOfWork, context: BotContext
) -> tuple[DiscordAdminSession, UUID]:
    session = _require_session(uow, context)
    application_id = _selected_application_id(session)
    if not _application_name(uow, application_id):
        raise HTTPException(404, "Selected RageAuth application no longer exists")
    return session, application_id


async def _license_info(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    code: str,
) -> LicenseInfo:
    license_obj = await _get_license_by_code(uow, application_id, code)
    user_info = None
    remaining_seconds = None
    if license_obj.activated_by_user_id:
        user = views.ui_admin.get_user(
            application_id, license_obj.activated_by_user_id, uow
        )
        if user:
            presence = get_user_presence(uow.redis_client, user["id"], application_id)
            known_ips = user.get("known_ip_addresses", [])
            membership = user["membership"]
            active_until = membership["active_until"]
            remaining_seconds = membership["remaining_seconds"]
            user_info = LicenseUserInfo(
                id=user["id"],
                username=user["username"],
                active_until=active_until,
                is_lifetime=membership["is_lifetime"],
                is_active=membership["is_active"],
                is_frozen=membership["is_frozen"],
                frozen_at=membership["frozen_at"],
                online=presence["online"],
                presence_status=presence["presence_status"],
                session_last_seen_at=presence["session_last_seen_at"],
                offline_since=presence["offline_since"],
                ip_addresses=[row["ip_address"] for row in known_ips],
                last_ip_seen_at=known_ips[0]["last_seen_at"] if known_ips else None,
            )

    return LicenseInfo(
        id=license_obj.id,
        application_id=license_obj.application_id,
        code=license_obj.code,
        duration_minutes=license_obj.limited_to_minutes,
        is_credentials_license=license_obj.is_credentials_license,
        is_banned=license_obj.is_banned,
        note=license_obj.note,
        license_type_name=license_obj.license_type_name,
        activated=license_obj.activated_by_user_id is not None,
        is_frozen=license_obj.is_frozen,
        frozen_at=license_obj.frozen_at,
        hardware_ids=license_obj.hardware_ids,
        gpu_hardware_ids=license_obj.gpu_hardware_ids,
        user=user_info,
        remaining_seconds=remaining_seconds,
    )


async def _get_license_by_code(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    code: str,
) -> license_endpoints.License:
    raw = await license_endpoints.get_license_by_code(uow, str(application_id), code)
    return license_endpoints.License.model_validate(raw)


@router.post("/auth/challenge", response_model=ChallengeResponse)
async def create_challenge(
    uow: SqlAlchemyUnitOfWork, data: ChallengeRequest
) -> ChallengeResponse:
    token, _ = _store(uow).create_challenge(
        data.discord_user_id, data.guild_id, data.discord_username
    )
    return ChallengeResponse(
        approval_url=f"{config.DISCORD_BOT_APPROVAL_BASE_URL}#{token}",
        challenge_token=token,
        expires_in_seconds=config.DISCORD_BOT_CHALLENGE_TTL_SECONDS,
    )


@router.post("/auth/challenge/status", response_model=SessionStatusResponse)
async def challenge_status(
    uow: SqlAlchemyUnitOfWork, data: ChallengeStatusRequest
) -> SessionStatusResponse:
    session = _store(uow).get_session(data.discord_user_id, data.guild_id)
    if session:
        return _session_status_response(uow, session)
    challenge = _store(uow).get_challenge(data.challenge_token)
    if not challenge:
        return SessionStatusResponse(authenticated=False)
    if (
        challenge.discord_user_id != data.discord_user_id
        or challenge.guild_id != data.guild_id
    ):
        raise HTTPException(403, "Discord login challenge does not match this account")
    return SessionStatusResponse(authenticated=False)


@router.post("/session/status", response_model=SessionStatusResponse)
async def session_status(
    uow: SqlAlchemyUnitOfWork, data: SessionStatusRequest
) -> SessionStatusResponse:
    session = _store(uow).get_session(data.discord_user_id, data.guild_id)
    if not session:
        return SessionStatusResponse(authenticated=False)
    return _session_status_response(uow, session)


def _session_status_response(
    uow: SqlAlchemyUnitOfWork, session: DiscordAdminSession
) -> SessionStatusResponse:
    application_id = (
        UUID(session.selected_application_id)
        if session.selected_application_id
        else None
    )
    return SessionStatusResponse(
        authenticated=True,
        expires_at=datetime.fromisoformat(session.expires_at),
        selected_application_id=application_id,
        selected_application_name=(
            _application_name(uow, application_id) if application_id else None
        ),
    )


@router.post("/session/logout", status_code=204)
async def logout(uow: SqlAlchemyUnitOfWork, data: SessionStatusRequest) -> None:
    session = _require_session(uow, data)
    application_id = (
        UUID(session.selected_application_id)
        if session.selected_application_id
        else None
    )
    _store(uow).revoke(data.discord_user_id, data.guild_id)
    if application_id:
        _write_audit(
            uow,
            application_id,
            data,
            "discord_bot.logout",
            "discord_session",
            data.discord_user_id,
        )


@router.post("/applications/list", response_model=list[ApplicationSummary])
async def list_applications(
    uow: SqlAlchemyUnitOfWork, data: SessionStatusRequest
) -> list[ApplicationSummary]:
    session = _require_session(uow, data)
    applications = views.ui_admin.list_applications(uow)
    return [
        ApplicationSummary(
            id=application["id"],
            name=application["name"],
            selected=str(application["id"]) == session.selected_application_id,
        )
        for application in applications
    ]


@router.post("/applications/select", response_model=SessionStatusResponse)
async def select_application(
    uow: SqlAlchemyUnitOfWork, data: SelectApplicationRequest
) -> SessionStatusResponse:
    _require_session(uow, data)
    name = _application_name(uow, data.application_id)
    if not name:
        raise HTTPException(404, "RageAuth application not found")
    session = _store(uow).select_application(
        data.discord_user_id, data.guild_id, str(data.application_id)
    )
    if not session:
        raise HTTPException(401, "Discord admin session expired")
    _write_audit(
        uow,
        data.application_id,
        data,
        "discord_bot.select_application",
        "application",
        data.application_id,
    )
    return _session_status_response(uow, session)


@router.post("/licenses/generate", response_model=GeneratedLicensesResponse)
async def generate_licenses(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    data: GenerateLicensesRequest,
) -> GeneratedLicensesResponse:
    _, application_id = _get_selected_application(uow, data)
    if data.amount > config.DISCORD_BOT_MAX_KEYS_PER_COMMAND:
        raise RequestValidationError(
            [{"loc": ["body", "amount"], "msg": "Too many licenses requested"}]
        )
    validation_data = license_endpoints.GenerateLicensesInBulkRequest(
        is_credentials_license=data.is_credentials_license,
        limited_to_minutes=data.duration_minutes,
        number_of_licenses=data.amount,
        license_type_id=data.license_type_id,
        code_prefix=data.prefix,
        code_pattern=data.pattern,
        code_character_set=data.character_set,
        note=data.note,
    )
    license_endpoints.apply_license_type_overrides(uow, application_id, validation_data)
    license_endpoints.validate_license_generation_format(validation_data)
    codes = executor.handle(
        commands.GenerateLicensesInBulk(
            application_id=application_id,
            is_credentials_license=validation_data.is_credentials_license,
            limited_to_minutes=validation_data.limited_to_minutes,
            number_of_licenses=validation_data.number_of_licenses,
            license_type_id=validation_data.license_type_id,
            code_prefix=validation_data.code_prefix,
            code_pattern=validation_data.code_pattern,
            code_character_set=validation_data.code_character_set,
            note=validation_data.note.strip() if validation_data.note else None,
        )
    )
    _write_audit(
        uow,
        application_id,
        data,
        "discord_bot.generate_licenses",
        "license",
        None,
        {
            "count": len(codes),
            "duration_minutes": validation_data.limited_to_minutes,
            "prefix": validation_data.code_prefix,
            "pattern": validation_data.code_pattern,
            "character_set": validation_data.code_character_set,
        },
    )
    return GeneratedLicensesResponse(
        codes=codes,
        duration_minutes=validation_data.limited_to_minutes,
        application_id=application_id,
    )


@router.post("/licenses/info", response_model=LicenseInfo)
async def license_info(uow: SqlAlchemyUnitOfWork, data: LicenseRequest) -> LicenseInfo:
    _, application_id = _get_selected_application(uow, data)
    result = await _license_info(uow, application_id, data.code)
    _write_audit(
        uow,
        application_id,
        data,
        "discord_bot.view_license",
        "license",
        result.id,
    )
    return result


@router.post("/licenses/reset-hwid", response_model=LicenseInfo)
async def reset_hwid(uow: SqlAlchemyUnitOfWork, data: LicenseRequest) -> LicenseInfo:
    _, application_id = _get_selected_application(uow, data)
    license_obj = await _get_license_by_code(uow, application_id, data.code)
    await license_endpoints.reset_license_hwid(uow, str(application_id), license_obj.id)
    _write_audit(
        uow,
        application_id,
        data,
        "discord_bot.reset_hwid",
        "license",
        license_obj.id,
    )
    return await _license_info(uow, application_id, data.code)


@router.post("/licenses/reset-gpu", response_model=LicenseInfo)
async def reset_gpu_hwid(
    uow: SqlAlchemyUnitOfWork, data: LicenseRequest
) -> LicenseInfo:
    _, application_id = _get_selected_application(uow, data)
    license_obj = await _get_license_by_code(uow, application_id, data.code)
    await license_endpoints.reset_license_gpu_hwid(
        uow, str(application_id), license_obj.id
    )
    _write_audit(
        uow,
        application_id,
        data,
        "discord_bot.reset_gpu_hwid",
        "license",
        license_obj.id,
    )
    return await _license_info(uow, application_id, data.code)


@router.post("/licenses/time", response_model=LicenseInfo)
async def adjust_license_time(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    data: LicenseTimeRequest,
) -> LicenseInfo:
    _, application_id = _get_selected_application(uow, data)
    license_obj = await _get_license_by_code(uow, application_id, data.code)
    delta = data.minutes if data.action == "add" else -data.minutes
    if license_obj.activated_by_user_id:
        try:
            executor.handle(
                commands.AdminApiAdjustUserMembershipTime(
                    application_id=application_id,
                    user_id=license_obj.activated_by_user_id,
                    adjustment_delta_minutes=delta,
                )
            )
        except service_exceptions.NotFoundException:
            raise HTTPException(404, "Activated license user not found")
        except protection_exceptions.NoUpgradePossible:
            raise HTTPException(409, "Cannot adjust a lifetime membership")
        except protection_exceptions.LicenseGateAdjustmentNotAllowed:
            raise HTTPException(
                409,
                "Only active memberships can receive time while the application gate is frozen",
            )
    else:
        if license_obj.limited_to_minutes is None:
            raise HTTPException(409, "Cannot adjust a lifetime license")
        updated_minutes = license_obj.limited_to_minutes + delta
        if updated_minutes < 1:
            raise HTTPException(409, "License duration must remain at least one minute")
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
                    409,
                    "Unused licenses cannot receive time while the application gate is frozen",
                )
            uow.session.execute(
                text("""
                    UPDATE license
                    SET limited_to_minutes = :minutes, updated_at = now()
                    WHERE application_id = :application_id
                      AND id = :id
                      AND is_deleted = false
                    """),
                {
                    "minutes": updated_minutes,
                    "application_id": application_id,
                    "id": license_obj.id,
                },
            )
            uow.commit()
    _write_audit(
        uow,
        application_id,
        data,
        f"discord_bot.{data.action}_time",
        "license",
        license_obj.id,
        {"minutes": data.minutes},
    )
    return await _license_info(uow, application_id, data.code)


async def _set_banned(
    uow: SqlAlchemyUnitOfWork, data: LicenseRequest, banned: bool
) -> LicenseInfo:
    _, application_id = _get_selected_application(uow, data)
    license_obj = await _get_license_by_code(uow, application_id, data.code)
    if banned:
        await license_endpoints.ban_license(uow, str(application_id), license_obj.id)
    else:
        await license_endpoints.unban_license(uow, str(application_id), license_obj.id)
    _write_audit(
        uow,
        application_id,
        data,
        "discord_bot.ban_license" if banned else "discord_bot.unban_license",
        "license",
        license_obj.id,
    )
    return await _license_info(uow, application_id, data.code)


@router.post("/licenses/ban", response_model=LicenseInfo)
async def ban_license(uow: SqlAlchemyUnitOfWork, data: LicenseRequest) -> LicenseInfo:
    return await _set_banned(uow, data, True)


@router.post("/licenses/unban", response_model=LicenseInfo)
async def unban_license(uow: SqlAlchemyUnitOfWork, data: LicenseRequest) -> LicenseInfo:
    return await _set_banned(uow, data, False)


@router.post("/licenses/delete", status_code=204)
async def delete_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    data: DeleteLicenseRequest,
) -> None:
    if not data.confirm:
        raise HTTPException(400, "Deletion must be explicitly confirmed")
    _, application_id = _get_selected_application(uow, data)
    license_obj = await _get_license_by_code(uow, application_id, data.code)
    executor.handle(
        commands.DeleteLicense(
            id=license_obj.id,
            application_id=application_id,
            revoke_granted_time=data.revoke_granted_time,
        )
    )
    _write_audit(
        uow,
        application_id,
        data,
        "discord_bot.delete_license",
        "license",
        license_obj.id,
        {"revoke_granted_time": data.revoke_granted_time},
    )


@router.post("/users/active", response_model=list[ActiveUser])
async def active_users(
    uow: SqlAlchemyUnitOfWork, data: SessionStatusRequest
) -> list[ActiveUser]:
    _, application_id = _get_selected_application(uow, data)
    users = views.admin.get_active_users(application_id, uow)
    presence = get_users_presence(
        uow.redis_client, [user["id"] for user in users], application_id
    )
    return [
        ActiveUser(
            id=user["id"],
            username=user["username"],
            active_until=user["active_until"],
            online=presence[str(user["id"])]["online"],
            last_seen_at=presence[str(user["id"])]["session_last_seen_at"],
        )
        for user in users[:50]
    ]
