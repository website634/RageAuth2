import json
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

import redis
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, PositiveInt, field_validator, model_validator
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from authgate import config
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as protection_exceptions
from authgate.domain.protection import license_codes
from authgate.domain.protection import model as protection_model
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork
from authgate.entrypoints.fastapi.api.ui_admin.v2_gateway_client import (
    GatewayAdminError,
    V2GatewayAdminClient,
)
from authgate.entrypoints.fastapi.session_presence import get_users_presence
from authgate.monitoring import queue_audit_monitor_event
from authgate.service_layer import exceptions as service_exceptions
from authgate.service_layer import handlers

from .dependencies.auth import AuthenticatedApplication

router = APIRouter(prefix="/licenses", tags=["License management"])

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
LicenseStatus = Literal[
    "unused",
    "active",
    "lifetime",
    "expired",
    "frozen",
    "banned",
]
LicenseStatusFilter = Literal[
    "all",
    "unused",
    "used",
    "active",
    "lifetime",
    "expired",
    "frozen",
    "banned",
]


class GenerateLicensesRequest(BaseModel):
    count: int = Field(ge=1, le=license_codes.MAX_BULK_LICENSE_GENERATION_COUNT)
    duration_minutes: PositiveInt | None = Field(
        default=None, le=license_codes.MAX_LICENSE_DURATION_MINUTES
    )
    lifetime: bool = False
    license_type_id: UUID | None = None
    reseller_id: UUID | None = None
    is_credentials_license: bool = True
    code_prefix: str = Field(
        default="",
        max_length=license_codes.LICENSE_CODE_PREFIX_MAX_LENGTH,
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

    @model_validator(mode="after")
    def validate_generation_options(self):
        if self.lifetime and self.duration_minutes is not None:
            raise ValueError("lifetime and duration_minutes cannot both be set")
        if self.license_type_id is not None and (
            self.lifetime or self.duration_minutes is not None
        ):
            raise ValueError(
                "license_type_id cannot be combined with lifetime or duration_minutes"
            )
        if (
            self.license_type_id is None
            and not self.lifetime
            and self.duration_minutes is None
        ):
            raise ValueError("Set license_type_id, duration_minutes, or lifetime=true")
        license_codes.validate_license_code_generation_options(
            prefix=self.code_prefix,
            pattern=self.code_pattern,
            character_set_name=self.code_character_set,
            count=self.count,
        )
        return self


class GeneratedLicenses(BaseModel):
    count: int
    codes: list[str]
    duration_minutes: int | None
    lifetime: bool
    license_type_id: UUID | None
    reseller_id: UUID | None


class AssignLicensesToResellerRequest(BaseModel):
    reseller_id: UUID
    codes: list[str] = Field(min_length=1, max_length=1000)

    @field_validator("codes")
    @classmethod
    def codes_are_valid_and_unique(cls, value: list[str]) -> list[str]:
        if any(not code or len(code) > 64 for code in value):
            raise ValueError("Each license code must contain 1-64 characters")
        if len(set(value)) != len(value):
            raise ValueError("License codes must be unique within the request")
        return value


class AssignedLicensesToReseller(BaseModel):
    reseller_id: UUID
    requested_count: int
    matched_count: int
    assigned_count: int
    already_assigned_count: int


class KnownIpAddress(BaseModel):
    ip_address: str
    last_seen_at: datetime


class RegisteredDevice(BaseModel):
    id: UUID
    hardware_id: str | None
    gpu_hardware_id: str | None
    machine_hwid_reset_pending: bool
    hardware_id_reset_at: datetime | None
    registered_at: datetime


class LicenseInfo(BaseModel):
    id: UUID
    application_id: UUID
    code: str
    created_at: datetime
    updated_at: datetime
    activated_at: datetime | None
    expires_at: datetime | None
    limited_to_minutes: int | None
    remaining_seconds: int | None
    note: str | None
    is_credentials_license: bool
    license_type_id: UUID | None
    license_type_name: str | None
    reseller_id: UUID | None
    reseller_name: str | None
    activated: bool
    is_used: bool
    is_active: bool
    is_expired: bool
    is_lifetime: bool
    membership_is_frozen: bool
    is_frozen: bool
    frozen_at: datetime | None
    application_gate_is_frozen: bool
    application_gate_frozen_at: datetime | None
    is_banned: bool
    ban_id: UUID | None
    ban_reason: str | None
    ban_decided_at: datetime | None
    status: LicenseStatus
    user_id: UUID | None
    user_identifier: str | None
    credential_type: str | None
    user_created_at: datetime | None
    last_seen_at: datetime | None
    devices: list[RegisteredDevice]
    known_ip_addresses: list[KnownIpAddress]
    online: bool
    presence_status: Literal["online", "offline"]
    session_last_seen_at: datetime | None
    offline_since: datetime | None
    session_count: int
    presence_timeout_seconds: int


class LicensePage(BaseModel):
    items: list[LicenseInfo]
    limit: int
    offset: int
    returned: int
    has_more: bool


class AddLicenseTimeRequest(BaseModel):
    minutes: PositiveInt = Field(le=5256000)


class BanLicenseRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class HardResetLicenseRequest(BaseModel):
    confirmation: Literal["HARD_RESET"]
    reason: str | None = Field(default=None, max_length=500)


class HardResetLicenseResponse(BaseModel):
    success: bool
    changed: bool
    previous_user_id: UUID | None
    core_sessions_revoked: int
    gateway_sessions_revoked: int
    gateway_binding_removed: bool
    gateway_inventory_removed: bool
    license: LicenseInfo


_LICENSE_SELECT = """
    SELECT
        l.id,
        l.application_id,
        l.code,
        l.created_at,
        l.updated_at,
        activation.activated_at,
        CASE
            WHEN l.activated AND NOT COALESCE(activation.is_lifetime, false)
                THEN activation.active_until
            ELSE NULL
        END AS expires_at,
        l.limited_to_minutes,
        CASE
            WHEN NOT l.activated AND l.limited_to_minutes IS NOT NULL
                THEN l.limited_to_minutes::bigint * 60
            WHEN COALESCE(activation.is_lifetime, false) THEN NULL
            WHEN activation.active_until IS NULL THEN 0
            ELSE GREATEST(
                0,
                FLOOR(EXTRACT(EPOCH FROM (
                    activation.active_until - COALESCE(
                        activation.frozen_at,
                        l.frozen_at,
                        app.license_gate_frozen_at,
                        now()
                    )
                )))::bigint
            )
        END AS remaining_seconds,
        l.note,
        l.is_credentials_license,
        l.license_type_id,
        lt.name AS license_type_name,
        l.reseller_id,
        r.name AS reseller_name,
        l.activated,
        l.activated AS is_used,
        CASE
            WHEN l.is_banned OR COALESCE(license_ban.status = 'banned', false)
                THEN false
            WHEN l.frozen_at IS NOT NULL THEN false
            WHEN NOT l.activated THEN false
            WHEN app.license_gate_frozen_at IS NOT NULL THEN false
            WHEN activation.frozen_at IS NOT NULL THEN false
            WHEN COALESCE(activation.is_lifetime, false) THEN true
            ELSE COALESCE(activation.active_until > now(), false)
        END AS is_active,
        CASE
            WHEN NOT l.activated OR COALESCE(activation.is_lifetime, false)
                THEN false
            ELSE COALESCE(
                activation.active_until <= COALESCE(
                    activation.frozen_at,
                    l.frozen_at,
                    app.license_gate_frozen_at,
                    now()
                ),
                true
            )
        END AS is_expired,
        COALESCE(activation.is_lifetime, false) AS is_lifetime,
        (
            activation.user_id IS NOT NULL
            AND (
                activation.frozen_at IS NOT NULL
                OR app.license_gate_frozen_at IS NOT NULL
            )
        ) AS membership_is_frozen,
        (
            app.license_gate_frozen_at IS NOT NULL
            OR l.frozen_at IS NOT NULL
            OR COALESCE(activation.frozen_by_license_id = l.id, false)
        ) AS is_frozen,
        COALESCE(
            l.frozen_at,
            activation.frozen_at,
            app.license_gate_frozen_at
        ) AS frozen_at,
        (app.license_gate_frozen_at IS NOT NULL) AS application_gate_is_frozen,
        app.license_gate_frozen_at AS application_gate_frozen_at,
        (l.is_banned OR COALESCE(license_ban.status = 'banned', false)) AS is_banned,
        license_ban.id AS ban_id,
        license_ban.reason AS ban_reason,
        license_ban.decided_at AS ban_decided_at,
        CASE
            WHEN l.is_banned OR COALESCE(license_ban.status = 'banned', false)
                THEN 'banned'
            WHEN app.license_gate_frozen_at IS NOT NULL THEN 'frozen'
            WHEN l.frozen_at IS NOT NULL THEN 'frozen'
            WHEN NOT l.activated THEN 'unused'
            WHEN activation.frozen_at IS NOT NULL THEN 'frozen'
            WHEN COALESCE(activation.is_lifetime, false) THEN 'lifetime'
            WHEN activation.active_until IS NULL OR activation.active_until <= now()
                THEN 'expired'
            ELSE 'active'
        END AS status,
        activation.user_id,
        CASE
            WHEN u.credentials_type = 'username_password' THEN u.username
            WHEN u.credentials_type = 'license_code' THEN u.license_code
            ELSE NULL
        END AS user_identifier,
        u.credentials_type AS credential_type,
        u.created_at AS user_created_at,
        (
            SELECT max(kip.last_seen_at)
            FROM known_ip_address kip
            WHERE kip.application_id = l.application_id
              AND kip.user_id = activation.user_id
        ) AS last_seen_at,
        COALESCE(
            (
                SELECT jsonb_agg(
                    jsonb_build_object(
                        'id', d.id,
                        'hardware_id', CASE
                            WHEN d.hardware_id_reset_at IS NULL THEN d.hardware_id
                            ELSE NULL
                        END,
                        'gpu_hardware_id', d.gpu_hardware_id,
                        'machine_hwid_reset_pending',
                            d.hardware_id_reset_at IS NOT NULL,
                        'hardware_id_reset_at', d.hardware_id_reset_at,
                        'registered_at', d.registered_at
                    )
                    ORDER BY d.registered_at DESC
                )
                FROM device d
                WHERE d.application_id = l.application_id
                  AND d.user_id = activation.user_id
            ),
            '[]'::jsonb
        ) AS devices,
        COALESCE(
            (
                SELECT jsonb_agg(
                    jsonb_build_object(
                        'ip_address', kip.ip_address,
                        'last_seen_at', kip.last_seen_at
                    )
                    ORDER BY kip.last_seen_at DESC
                )
                FROM known_ip_address kip
                WHERE kip.application_id = l.application_id
                  AND kip.user_id = activation.user_id
            ),
            '[]'::jsonb
        ) AS known_ip_addresses
    FROM license l
    JOIN application app
      ON app.id = l.application_id
    LEFT JOIN license_type lt
      ON lt.application_id = l.application_id
     AND lt.id = l.license_type_id
    LEFT JOIN reseller r
      ON r.application_id = l.application_id
     AND r.id = l.reseller_id
    LEFT JOIN LATERAL (
        SELECT
            m.user_id,
            m.active_until,
            m.is_lifetime,
            m.frozen_at,
            m.frozen_by_license_id,
            ma.occurred_at AS activated_at
        FROM membership_license_adjustment mla
        JOIN membership_adjustment ma
          ON ma.application_id = mla.application_id
         AND ma.id = mla.id
        JOIN membership m
          ON m.application_id = mla.application_id
         AND m.id = mla.membership_id
        WHERE mla.application_id = l.application_id
          AND mla.license_id = l.id
          AND mla.revoked_at IS NULL
        ORDER BY ma.occurred_at DESC
        LIMIT 1
    ) activation ON true
    LEFT JOIN "user" u
      ON u.application_id = l.application_id
     AND u.id = activation.user_id
     AND u.is_deleted = false
    LEFT JOIN LATERAL (
        SELECT b.id, latest.status, latest.reason, latest.decided_at
        FROM ban b
        JOIN LATERAL (
            SELECT bd.status, bd.reason, bd.decided_at
            FROM ban_decision bd
            WHERE bd.application_id = b.application_id
              AND bd.ban_id = b.id
            ORDER BY bd.sequence DESC
            LIMIT 1
        ) latest ON true
        WHERE b.application_id = l.application_id
          AND b.type = 'license'
          AND b.identifier = l.id::text
          AND b.is_deleted = false
        LIMIT 1
    ) license_ban ON true
"""


def _empty_presence() -> dict:
    return {
        "online": False,
        "presence_status": "offline",
        "session_last_seen_at": None,
        "offline_since": None,
        "session_count": 0,
        "presence_timeout_seconds": config.SESSION_PRESENCE_TIMEOUT_SECONDS,
    }


def _attach_presence(uow, rows: list[dict], application_id: UUID) -> list[dict]:
    user_ids = [row["user_id"] for row in rows if row["user_id"] is not None]
    try:
        presence = get_users_presence(
            uow.redis_client,
            user_ids,
            application_id=application_id,
        )
    except redis.RedisError:
        presence = {}
    for row in rows:
        state = (
            presence.get(str(row["user_id"]), _empty_presence())
            if row["user_id"] is not None
            else _empty_presence()
        )
        row.update(state)
    return rows


def _fetch_license(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    *,
    license_id: UUID | None = None,
    code: str | None = None,
) -> dict:
    if (license_id is None) == (code is None):
        raise ValueError("Provide exactly one license identifier")
    identifier_clause = "l.id = :license_id" if license_id else "l.code = :code"
    with uow:
        row = (
            uow.session.execute(
                text(_LICENSE_SELECT + f"""
                    WHERE l.application_id = :application_id
                      AND {identifier_clause}
                      AND l.is_deleted = false
                    """),
                {
                    "application_id": application_id,
                    "license_id": license_id,
                    "code": code,
                },
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(status_code=404, detail="License not found")
    return _attach_presence(uow, [dict(row)], application_id)[0]


def _client_ip(request: Request) -> str | None:
    if config.TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",", 1)[0].strip()
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else None


def _write_audit(
    uow,
    request: Request,
    application_id: UUID,
    action: str,
    target_id: UUID | None = None,
    metadata: dict | None = None,
) -> None:
    audit_metadata = metadata or {}
    ip_address = _client_ip(request)
    uow.session.execute(
        text("""
            INSERT INTO audit_log (
                id, application_id, actor_type, actor_id, action,
                target_type, target_id, metadata, ip_address
            )
            VALUES (
                :id, :application_id, 'admin_api', :actor_id, :action,
                'license', :target_id, CAST(:metadata AS jsonb), :ip_address
            )
            """),
        {
            "id": uuid4(),
            "application_id": application_id,
            "actor_id": str(application_id),
            "action": action,
            "target_id": str(target_id) if target_id else None,
            "metadata": json.dumps(audit_metadata),
            "ip_address": ip_address,
        },
    )
    queue_audit_monitor_event(
        uow,
        application_id=str(application_id),
        actor_type="admin_api",
        actor_id=str(application_id),
        action=action,
        target_type="license",
        target_id=str(target_id) if target_id else None,
        ip_address=ip_address,
        metadata=audit_metadata,
    )


def _audit_after_command(
    uow: SqlAlchemyUnitOfWork,
    request: Request,
    application_id: UUID,
    action: str,
    target_id: UUID | None = None,
    metadata: dict | None = None,
) -> None:
    with uow:
        _write_audit(
            uow,
            request,
            application_id,
            action,
            target_id,
            metadata,
        )
        uow.commit()


@router.post("/generate", status_code=201)
async def generate_licenses(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: GenerateLicensesRequest,
) -> GeneratedLicenses:
    duration_minutes = data.duration_minutes
    is_credentials_license = data.is_credentials_license
    if data.license_type_id is not None:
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
                        "application_id": authenticated_application.id,
                        "license_type_id": data.license_type_id,
                    },
                )
                .mappings()
                .one_or_none()
            )
        if not license_type:
            raise HTTPException(status_code=404, detail="License type not found")
        duration_minutes = license_type["limited_to_minutes"]
        is_credentials_license = license_type["is_credentials_license"]
    elif data.lifetime:
        duration_minutes = None

    try:
        codes = executor.handle(
            commands.GenerateLicensesInBulk(
                application_id=authenticated_application.id,
                is_credentials_license=is_credentials_license,
                limited_to_minutes=duration_minutes,
                number_of_licenses=data.count,
                license_type_id=data.license_type_id,
                code_prefix=data.code_prefix,
                code_pattern=data.code_pattern,
                code_character_set=data.code_character_set,
                note=data.note,
                reseller_id=data.reseller_id,
            )
        )
    except license_codes.LicenseCodeGenerationError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="A generated key collided; retry the request",
        ) from error
    except service_exceptions.NotFoundException as error:
        detail = (
            "Active reseller space not found"
            if data.reseller_id is not None
            else "Application not found"
        )
        raise HTTPException(status_code=404, detail=detail) from error

    _audit_after_command(
        uow,
        request,
        authenticated_application.id,
        "admin_api.license.generate",
        metadata={
            "count": len(codes),
            "duration_minutes": duration_minutes,
            "lifetime": duration_minutes is None,
            "license_type_id": (
                str(data.license_type_id) if data.license_type_id else None
            ),
            "reseller_id": str(data.reseller_id) if data.reseller_id else None,
        },
    )
    return GeneratedLicenses(
        count=len(codes),
        codes=codes,
        duration_minutes=duration_minutes,
        lifetime=duration_minutes is None,
        license_type_id=data.license_type_id,
        reseller_id=data.reseller_id,
    )


@router.post("/assign-reseller", status_code=200)
async def assign_licenses_to_reseller(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: AssignLicensesToResellerRequest,
) -> AssignedLicensesToReseller:
    with uow:
        reseller_exists = uow.session.execute(
            text("""
                SELECT 1
                FROM reseller
                WHERE application_id = :application_id
                  AND id = :reseller_id
                  AND is_token_only = true
                  AND is_active = true
                FOR SHARE
                """),
            {
                "application_id": authenticated_application.id,
                "reseller_id": data.reseller_id,
            },
        ).scalar_one_or_none()
        if reseller_exists is None:
            raise HTTPException(404, "Active reseller space not found")

        rows = (
            uow.session.execute(
                text("""
                    SELECT id, code, reseller_id
                    FROM license
                    WHERE application_id = :application_id
                      AND code = ANY(CAST(:codes AS text[]))
                      AND is_deleted = false
                    FOR UPDATE
                    """),
                {
                    "application_id": authenticated_application.id,
                    "codes": data.codes,
                },
            )
            .mappings()
            .all()
        )
        if len(rows) != len(data.codes):
            raise HTTPException(
                404,
                "One or more license codes were not found in this application",
            )
        if any(
            row["reseller_id"] is not None and row["reseller_id"] != data.reseller_id
            for row in rows
        ):
            raise HTTPException(
                409,
                "One or more licenses already belong to another reseller space",
            )

        license_ids = [row["id"] for row in rows if row["reseller_id"] is None]
        assigned_count = 0
        if license_ids:
            result = uow.session.execute(
                text("""
                    UPDATE license
                    SET reseller_id = :reseller_id,
                        updated_at = now()
                    WHERE application_id = :application_id
                      AND id = ANY(CAST(:license_ids AS uuid[]))
                      AND reseller_id IS NULL
                    """),
                {
                    "application_id": authenticated_application.id,
                    "reseller_id": data.reseller_id,
                    "license_ids": license_ids,
                },
            )
            assigned_count = result.rowcount

        _write_audit(
            uow,
            request,
            authenticated_application.id,
            "admin_api.license.assign_reseller",
            metadata={
                "reseller_id": str(data.reseller_id),
                "requested_count": len(data.codes),
                "assigned_count": assigned_count,
                "already_assigned_count": len(rows) - assigned_count,
            },
        )
        uow.commit()

    return AssignedLicensesToReseller(
        reseller_id=data.reseller_id,
        requested_count=len(data.codes),
        matched_count=len(rows),
        assigned_count=assigned_count,
        already_assigned_count=len(rows) - assigned_count,
    )


@router.get("", status_code=200)
async def list_licenses(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    status_filter: LicenseStatusFilter = Query(default="all", alias="status"),
    search: str | None = Query(default=None, min_length=1, max_length=64),
    reseller_id: UUID | None = Query(default=None),
) -> LicensePage:
    search_clause = "AND strpos(lower(l.code), lower(:search)) > 0" if search else ""
    reseller_clause = "AND l.reseller_id = :reseller_id" if reseller_id else ""
    with uow:
        rows = (
            uow.session.execute(
                text(f"""
                    SELECT *
                    FROM (
                        {_LICENSE_SELECT}
                        WHERE l.application_id = :application_id
                          AND l.is_deleted = false
                          {search_clause}
                          {reseller_clause}
                    ) license_info
                    WHERE :status_filter = 'all'
                       OR (:status_filter = 'used' AND license_info.activated = true)
                       OR license_info.status = :status_filter
                    ORDER BY license_info.created_at DESC, license_info.id DESC
                    LIMIT :row_limit OFFSET :offset
                    """),
                {
                    "application_id": authenticated_application.id,
                    "search": search,
                    "reseller_id": reseller_id,
                    "status_filter": status_filter,
                    "row_limit": limit + 1,
                    "offset": offset,
                },
            )
            .mappings()
            .all()
        )
    has_more = len(rows) > limit
    items = _attach_presence(
        uow,
        [dict(row) for row in rows[:limit]],
        authenticated_application.id,
    )
    return LicensePage(
        items=[LicenseInfo(**item) for item in items],
        limit=limit,
        offset=offset,
        returned=len(items),
        has_more=has_more,
    )


@router.get("/by-code/{code}", status_code=200)
async def get_license_by_code(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    code: str,
) -> LicenseInfo:
    return LicenseInfo(**_fetch_license(uow, authenticated_application.id, code=code))


@router.get("/{license_id}", status_code=200)
async def get_license(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
) -> LicenseInfo:
    return LicenseInfo(
        **_fetch_license(
            uow,
            authenticated_application.id,
            license_id=license_id,
        )
    )


def _raise_freeze_error(error: Exception) -> None:
    if isinstance(error, service_exceptions.NotFoundException):
        raise HTTPException(status_code=404, detail="License not found")
    if isinstance(error, protection_exceptions.LicenseNotActivated):
        raise HTTPException(status_code=409, detail="License is not activated")
    if isinstance(error, protection_exceptions.MembershipAlreadyFrozen):
        raise HTTPException(status_code=409, detail="License is already frozen")
    if isinstance(error, protection_exceptions.MembershipNotFrozen):
        raise HTTPException(status_code=409, detail="License is not frozen")
    if isinstance(error, protection_exceptions.FrozenMembership):
        raise HTTPException(
            status_code=409,
            detail="The application-wide license gate is frozen",
        )
    if isinstance(error, protection_exceptions.MembershipFrozenByAnotherLicense):
        raise HTTPException(
            status_code=409,
            detail="The membership was frozen by another license",
        )
    if isinstance(error, protection_exceptions.InactiveMembership):
        raise HTTPException(
            status_code=409,
            detail="Expired licenses cannot be frozen",
        )
    raise error


async def _set_license_frozen(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    license_id: UUID,
    frozen: bool,
) -> LicenseInfo:
    _fetch_license(uow, application_id, license_id=license_id)
    command_type = commands.FreezeLicense if frozen else commands.UnfreezeLicense
    try:
        executor.handle(
            command_type(application_id=application_id, license_id=license_id)
        )
    except (
        service_exceptions.NotFoundException,
        protection_exceptions.LicenseNotActivated,
        protection_exceptions.MembershipAlreadyFrozen,
        protection_exceptions.MembershipNotFrozen,
        protection_exceptions.MembershipFrozenByAnotherLicense,
        protection_exceptions.InactiveMembership,
        protection_exceptions.FrozenMembership,
    ) as error:
        _raise_freeze_error(error)
    _audit_after_command(
        uow,
        request,
        application_id,
        "admin_api.license.freeze" if frozen else "admin_api.license.unfreeze",
        license_id,
    )
    return LicenseInfo(**_fetch_license(uow, application_id, license_id=license_id))


@router.post("/{license_id}/freeze", status_code=200)
async def freeze_license(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
) -> LicenseInfo:
    return await _set_license_frozen(
        request,
        executor,
        uow,
        authenticated_application.id,
        license_id,
        True,
    )


@router.post("/{license_id}/unfreeze", status_code=200)
async def unfreeze_license(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
) -> LicenseInfo:
    return await _set_license_frozen(
        request,
        executor,
        uow,
        authenticated_application.id,
        license_id,
        False,
    )


@router.post("/{license_id}/ban", status_code=200)
async def ban_license(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
    data: BanLicenseRequest,
) -> LicenseInfo:
    with uow:
        handlers.lock_license_ban_transition(uow, authenticated_application.id)
        result = uow.session.execute(
            text("""
                UPDATE license
                SET is_banned = true, updated_at = now()
                WHERE application_id = :application_id
                  AND id = :license_id
                  AND is_deleted = false
                """),
            {
                "application_id": authenticated_application.id,
                "license_id": license_id,
            },
        )
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="License not found")
        ban = uow.bans.get_by_type_and_identifier(
            authenticated_application.id,
            protection_model.BanType.LICENSE,
            str(license_id),
        )
        if ban is None:
            ban = protection_model.ban_license(
                authenticated_application.id,
                license_id,
                data.reason,
                protection_model.DecidedBy.ADMIN,
            )
            uow.bans.add(ban)
        elif not ban.is_active:
            ban.report(data.reason, protection_model.DecidedBy.ADMIN)
            uow.bans.add(ban)
        handlers.revoke_license_user_sessions(uow, authenticated_application.id, license_id)
        _write_audit(
            uow,
            request,
            authenticated_application.id,
            "admin_api.license.ban",
            license_id,
            {"reason": data.reason},
        )
        uow.commit()
    return LicenseInfo(
        **_fetch_license(
            uow,
            authenticated_application.id,
            license_id=license_id,
        )
    )


@router.post("/{license_id}/unban", status_code=200)
async def unban_license(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
    data: BanLicenseRequest,
) -> LicenseInfo:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE license
                SET is_banned = false, updated_at = now()
                WHERE application_id = :application_id
                  AND id = :license_id
                  AND is_deleted = false
                """),
            {
                "application_id": authenticated_application.id,
                "license_id": license_id,
            },
        )
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="License not found")
        ban = uow.bans.get_by_type_and_identifier(
            authenticated_application.id,
            protection_model.BanType.LICENSE,
            str(license_id),
        )
        if ban is not None and ban.is_active:
            ban.unban(data.reason, protection_model.DecidedBy.ADMIN)
            uow.bans.add(ban)
        _write_audit(
            uow,
            request,
            authenticated_application.id,
            "admin_api.license.unban",
            license_id,
            {"reason": data.reason},
        )
        uow.commit()
    return LicenseInfo(
        **_fetch_license(
            uow,
            authenticated_application.id,
            license_id=license_id,
        )
    )


def _get_activated_user(uow, application_id: UUID, license_id: UUID):
    license_exists = uow.session.execute(
        text("""
            SELECT activated
            FROM license
            WHERE application_id = :application_id
              AND id = :license_id
              AND is_deleted = false
            """),
        {"application_id": application_id, "license_id": license_id},
    ).scalar_one_or_none()
    if license_exists is None:
        raise HTTPException(status_code=404, detail="License not found")
    if not license_exists:
        raise HTTPException(status_code=409, detail="License is not activated")
    user = uow.users.get_by_license_id(license_id, application_id)
    if not user:
        raise HTTPException(status_code=409, detail="Activated license user not found")
    return user


def _require_license_hard_reset_access(application_id: UUID) -> None:
    if (
        not config.V2_CONTROL_PLANE_ENABLED
        or not config.V2_LICENSE_HARD_RESET_ENABLED
        or str(application_id).lower() != config.V2_APPLICATION_ID.lower()
    ):
        raise HTTPException(
            status_code=404, detail="License hard reset is not available"
        )


async def _reset_v2_gateway_identity(user_id: UUID) -> dict:
    try:
        result = await V2GatewayAdminClient().request(
            method="DELETE",
            path=f"/v2/device-bindings/{user_id}",
            require_approval=True,
        )
    except GatewayAdminError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail={
                "code": error.code,
                "message": "Hard reset aborted because V2 gateway cleanup failed.",
            },
        ) from error
    if (
        result.get("success") is not True
        or type(result.get("revoked_sessions")) is not int
        or result["revoked_sessions"] < 0
        or type(result.get("removed")) is not bool
        or type(result.get("hardware_inventory_removed")) is not bool
    ):
        raise HTTPException(
            status_code=502,
            detail={
                "code": "gateway_cleanup_response_invalid",
                "message": "Hard reset aborted because V2 gateway cleanup was not confirmed.",
            },
        )
    return result


@router.post("/cod/{license_id}/hard-reset", status_code=200)
@router.post("/arc/{license_id}/hard-reset", status_code=200)
@router.post("/{license_id}/hard-reset", status_code=200)
async def hard_reset_license(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
    data: HardResetLicenseRequest,
) -> HardResetLicenseResponse:
    application_id = authenticated_application.id
    _require_license_hard_reset_access(application_id)

    previous_user_id = None
    core_sessions_revoked = 0
    gateway_cleanup = {
        "revoked_sessions": 0,
        "removed": False,
        "hardware_inventory_removed": False,
    }
    changed = False

    with uow:
        target = (
            uow.session.execute(
                text("""
                    SELECT
                        l.activated,
                        l.frozen_at,
                        activation.adjustment_id,
                        activation.membership_id,
                        activation.user_id
                    FROM license l
                    LEFT JOIN LATERAL (
                        SELECT
                            mla.id AS adjustment_id,
                            mla.membership_id,
                            m.user_id
                        FROM membership_license_adjustment mla
                        JOIN membership m
                          ON m.application_id = mla.application_id
                         AND m.id = mla.membership_id
                        WHERE mla.application_id = l.application_id
                          AND mla.license_id = l.id
                          AND mla.revoked_at IS NULL
                        LIMIT 1
                    ) activation ON true
                    WHERE l.application_id = :application_id
                      AND l.id = :license_id
                      AND l.is_deleted = false
                    FOR UPDATE OF l
                    """),
                {"application_id": application_id, "license_id": license_id},
            )
            .mappings()
            .one_or_none()
        )
        if not target:
            raise HTTPException(status_code=404, detail="License not found")
        if target["activated"] and target["user_id"] is None:
            raise HTTPException(
                status_code=409,
                detail="Activated license binding is inconsistent; no data was changed",
            )

        previous_user_id = target["user_id"]
        if previous_user_id is not None:
            gateway_cleanup = await _reset_v2_gateway_identity(previous_user_id)
            user = uow.users.get(previous_user_id, application_id)
            if not user:
                raise HTTPException(
                    status_code=409,
                    detail="Activated license user not found; no data was changed",
                )

            active_sessions = uow.sessions.get_active_sessions_for_user(user.id)
            core_sessions_revoked = len(active_sessions)
            for session in active_sessions:
                uow.sessions.delete(session)

            uow.session.execute(
                text("""
                    DELETE FROM application_license_gate_membership
                    WHERE application_id = :application_id
                      AND membership_id = :membership_id
                    """),
                {
                    "application_id": application_id,
                    "membership_id": target["membership_id"],
                },
            )
            uow.session.execute(
                text("""
                    UPDATE membership
                    SET frozen_at = NULL,
                        frozen_by_license_id = NULL,
                        session_invalid_before = now(),
                        updated_at = now()
                    WHERE application_id = :application_id
                      AND id = :membership_id
                    """),
                {
                    "application_id": application_id,
                    "membership_id": target["membership_id"],
                },
            )
            revoked = uow.session.execute(
                text("""
                    UPDATE membership_license_adjustment
                    SET revoked_at = now()
                    WHERE application_id = :application_id
                      AND id = :adjustment_id
                      AND license_id = :license_id
                      AND revoked_at IS NULL
                    """),
                {
                    "application_id": application_id,
                    "adjustment_id": target["adjustment_id"],
                    "license_id": license_id,
                },
            )
            if revoked.rowcount != 1:
                raise HTTPException(
                    status_code=409,
                    detail="License binding changed during hard reset; retry after fetching it",
                )
            for table_name in ("user_variable", "device", "known_ip_address"):
                uow.session.execute(
                    text(f"""
                        DELETE FROM {table_name}
                        WHERE application_id = :application_id
                          AND user_id = :user_id
                        """),
                    {"application_id": application_id, "user_id": previous_user_id},
                )
            uow.session.execute(
                text("""
                    UPDATE "user"
                    SET username = NULL,
                        password = NULL,
                        license_id = NULL,
                        license_code = NULL,
                        email = NULL,
                        password_reset_token_hash = NULL,
                        password_reset_expires_at = NULL,
                        is_deleted = true,
                        updated_at = now()
                    WHERE application_id = :application_id
                      AND id = :user_id
                    """),
                {"application_id": application_id, "user_id": previous_user_id},
            )
            changed = True

        license_update = uow.session.execute(
            text("""
                UPDATE license
                SET activated = false,
                    frozen_at = NULL,
                    updated_at = now()
                WHERE application_id = :application_id
                  AND id = :license_id
                  AND is_deleted = false
                """),
            {"application_id": application_id, "license_id": license_id},
        )
        if license_update.rowcount != 1:
            raise HTTPException(status_code=404, detail="License not found")
        changed = changed or bool(target["activated"] or target["frozen_at"])

        _write_audit(
            uow,
            request,
            application_id,
            "admin_api.license.hard_reset",
            license_id,
            {
                "previous_user_id": (
                    str(previous_user_id) if previous_user_id is not None else None
                ),
                "reason": data.reason,
                "changed": changed,
                "core_sessions_revoked": core_sessions_revoked,
                "gateway_sessions_revoked": int(
                    gateway_cleanup.get("revoked_sessions", 0)
                ),
                "gateway_binding_removed": bool(gateway_cleanup.get("removed")),
                "gateway_inventory_removed": bool(
                    gateway_cleanup.get("hardware_inventory_removed")
                ),
            },
        )
        uow.commit()

    return HardResetLicenseResponse(
        success=True,
        changed=changed,
        previous_user_id=previous_user_id,
        core_sessions_revoked=core_sessions_revoked,
        gateway_sessions_revoked=int(gateway_cleanup.get("revoked_sessions", 0)),
        gateway_binding_removed=bool(gateway_cleanup.get("removed")),
        gateway_inventory_removed=bool(
            gateway_cleanup.get("hardware_inventory_removed")
        ),
        license=LicenseInfo(
            **_fetch_license(uow, application_id, license_id=license_id)
        ),
    )


@router.post("/{license_id}/reset-hwid", status_code=200)
async def reset_license_hwid(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
) -> LicenseInfo:
    with uow:
        user = _get_activated_user(
            uow,
            authenticated_application.id,
            license_id,
        )
        protection_model.revoke_all_user_sessions(user, uow.sessions)
        for device in list(user.registered_devices):
            user.unregister_device(device.id, uow.sessions)
        uow.users.add(user)
        _write_audit(
            uow,
            request,
            authenticated_application.id,
            "admin_api.license.reset_hwid",
            license_id,
            {"user_id": str(user.id)},
        )
        uow.commit()
    return LicenseInfo(
        **_fetch_license(
            uow,
            authenticated_application.id,
            license_id=license_id,
        )
    )


@router.post("/{license_id}/reset-gpu-hwid", status_code=200)
async def reset_license_gpu_hwid(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
) -> LicenseInfo:
    with uow:
        user = _get_activated_user(
            uow,
            authenticated_application.id,
            license_id,
        )
        protection_model.revoke_all_user_sessions(user, uow.sessions)
        result = uow.session.execute(
            text("""
                UPDATE device
                SET gpu_hardware_id = NULL, updated_at = now()
                WHERE application_id = :application_id
                  AND user_id = :user_id
                  AND gpu_hardware_id IS NOT NULL
                """),
            {
                "application_id": authenticated_application.id,
                "user_id": user.id,
            },
        )
        _write_audit(
            uow,
            request,
            authenticated_application.id,
            "admin_api.license.reset_gpu_hwid",
            license_id,
            {"user_id": str(user.id), "devices_updated": result.rowcount or 0},
        )
        uow.commit()
    return LicenseInfo(
        **_fetch_license(
            uow,
            authenticated_application.id,
            license_id=license_id,
        )
    )


@router.post("/{license_id}/add-time", status_code=200)
async def add_license_time(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
    data: AddLicenseTimeRequest,
) -> LicenseInfo:
    current = _fetch_license(
        uow,
        authenticated_application.id,
        license_id=license_id,
    )
    if current["is_lifetime"] or (
        not current["activated"] and current["limited_to_minutes"] is None
    ):
        raise HTTPException(
            status_code=409,
            detail="Cannot add time to a lifetime license",
        )
    if current["application_gate_is_frozen"] and not current["activated"]:
        raise HTTPException(
            status_code=409,
            detail="Unused licenses cannot receive time while the application gate is frozen",
        )
    if (
        current["application_gate_is_frozen"]
        and current["activated"]
        and (current["remaining_seconds"] or 0) <= 0
    ):
        raise HTTPException(
            status_code=409,
            detail="Only licenses active when the application gate froze can receive time",
        )
    if current["activated"]:
        if current["user_id"] is None:
            raise HTTPException(
                status_code=409,
                detail="Activated license user not found",
            )
        try:
            executor.handle(
                commands.AdminApiAdjustUserMembershipTime(
                    application_id=authenticated_application.id,
                    user_id=current["user_id"],
                    adjustment_delta_minutes=data.minutes,
                    effective_reference_time=current["application_gate_frozen_at"],
                )
            )
        except service_exceptions.NotFoundException as error:
            raise HTTPException(status_code=404, detail="User not found") from error
        except protection_exceptions.NoUpgradePossible as error:
            raise HTTPException(
                status_code=409,
                detail="Cannot add time to a lifetime membership",
            ) from error
        except protection_exceptions.LicenseGateAdjustmentNotAllowed as error:
            raise HTTPException(
                status_code=409,
                detail="Only licenses active when the application gate froze can receive time",
            ) from error
        _audit_after_command(
            uow,
            request,
            authenticated_application.id,
            "admin_api.license.add_time",
            license_id,
            {"user_id": str(current["user_id"]), "minutes": data.minutes},
        )
    else:
        with uow:
            gate_row = (
                uow.session.execute(
                    text("""
                        SELECT license_gate_frozen_at
                        FROM application
                        WHERE id = :application_id
                        FOR SHARE
                        """),
                    {"application_id": authenticated_application.id},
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
                      AND id = :license_id
                      AND activated = false
                      AND is_deleted = false
                      AND limited_to_minutes IS NOT NULL
                      AND NOT EXISTS (
                        SELECT 1
                        FROM application app
                        WHERE app.id = :application_id
                          AND app.license_gate_frozen_at IS NOT NULL
                      )
                    """),
                {
                    "application_id": authenticated_application.id,
                    "license_id": license_id,
                    "minutes": data.minutes,
                },
            )
            if result.rowcount == 0:
                raise HTTPException(
                    status_code=409,
                    detail="License state changed; fetch it and retry",
                )
            _write_audit(
                uow,
                request,
                authenticated_application.id,
                "admin_api.license.add_time",
                license_id,
                {"minutes": data.minutes, "unused_license": True},
            )
            uow.commit()
    return LicenseInfo(
        **_fetch_license(
            uow,
            authenticated_application.id,
            license_id=license_id,
        )
    )


@router.delete("/{license_id}", status_code=204)
async def delete_license(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    license_id: UUID,
    revoke_granted_time: bool = False,
) -> None:
    _fetch_license(
        uow,
        authenticated_application.id,
        license_id=license_id,
    )
    try:
        executor.handle(
            commands.DeleteLicense(
                id=license_id,
                application_id=authenticated_application.id,
                revoke_granted_time=revoke_granted_time,
            )
        )
    except service_exceptions.NotFoundException as error:
        raise HTTPException(status_code=404, detail="License not found") from error
    _audit_after_command(
        uow,
        request,
        authenticated_application.id,
        "admin_api.license.delete",
        license_id,
        {"revoke_granted_time": revoke_granted_time},
    )
    return None
