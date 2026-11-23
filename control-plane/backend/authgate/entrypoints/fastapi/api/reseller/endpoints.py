import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from uuid import UUID, uuid4

import jwt
import redis
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, Field, PositiveInt, model_validator
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from authgate import config
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as protection_exceptions
from authgate.domain.protection import license_codes
from authgate.domain.protection import model as protection_model
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    PasswordHasher,
    SqlAlchemyUnitOfWork,
)
from authgate.entrypoints.fastapi.jwt_security import (
    JWT_ISSUER,
    JWT_REQUIRED_CLAIMS,
    RESELLER_JWT_AUDIENCE,
    RESELLER_JWT_SIGNING_KEY,
)
from authgate.entrypoints.fastapi.session_presence import get_users_presence
from authgate.monitoring import emit_request_event
from authgate.monitoring import queue_audit_monitor_event
from authgate.service_layer import exceptions as service_exceptions
from authgate.service_layer import handlers

from . import access_tokens
from .integration_auth import authenticate_integration_request

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 12

router = APIRouter()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/token", auto_error=False)


class ResellerLoginRequest(BaseModel):
    application_id: UUID
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=1, max_length=255)


class ResellerPublic(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    username: str | None
    max_keys_total: int | None
    remaining_keys: int | None
    balance_cents: int
    unlimited_access: bool = False


class ResellerToken(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    reseller: ResellerPublic


class ResellerClaims(BaseModel):
    reseller_id: UUID
    application_id: UUID
    scopes: set[str] = Field(
        default_factory=lambda: set(access_tokens.ACTIVE_RESELLER_API_SCOPES)
    )
    token_id: UUID | None = None
    auth_mode: Literal["jwt", "access_token", "integration"] = "jwt"


class GenerateLicensesRequest(BaseModel):
    license_type_id: UUID | None = None
    duration_minutes: PositiveInt | None = Field(default=None, le=5256000)
    lifetime: bool = False
    count: int = Field(ge=1, le=1000)
    code_prefix: str = Field(
        default="",
        max_length=license_codes.LICENSE_CODE_PREFIX_MAX_LENGTH,
    )
    code_pattern: str = Field(
        default=license_codes.DEFAULT_LICENSE_CODE_PATTERN,
        min_length=1,
        max_length=license_codes.LICENSE_CODE_MAX_LENGTH,
    )
    code_character_set: Literal[
        "upper_alnum",
        "lower_alnum",
        "mixed_alnum",
        "letters",
        "lower_letters",
        "mixed_letters",
        "numbers",
        "hex",
    ] = license_codes.DEFAULT_LICENSE_CODE_CHARACTER_SET
    note: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def validate_duration_source(self):
        if self.lifetime and self.duration_minutes is not None:
            raise ValueError("lifetime and duration_minutes cannot both be set")
        if self.license_type_id is not None and (
            self.lifetime or self.duration_minutes is not None
        ):
            raise ValueError(
                "Use either license_type_id or a custom duration, not both"
            )
        try:
            license_codes.validate_license_code_generation_options(
                prefix=self.code_prefix,
                pattern=self.code_pattern,
                character_set_name=self.code_character_set,
                count=self.count,
            )
        except ValueError as error:
            raise ValueError(str(error)) from error
        return self


class AddTimeRequest(BaseModel):
    minutes: PositiveInt = Field(le=5256000)


class BanLicenseRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class SellerSettingsPublic(BaseModel):
    application_id: UUID
    default_license_type_id: UUID | None
    max_keys_per_generation: int | None
    license_generation_cost_cents: int
    allow_hwid_reset: bool
    allow_add_time: bool
    allow_view_user_hwid: bool
    allow_view_user_ips: bool


def _create_access_token(reseller_id: UUID, application_id: UUID) -> tuple[str, int]:
    expires_delta = timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    expires_at = datetime.now(timezone.utc) + expires_delta
    payload = {
        "sub": str(reseller_id),
        "application_id": str(application_id),
        "token_type": "reseller_access",
        "iss": JWT_ISSUER,
        "aud": RESELLER_JWT_AUDIENCE,
        "exp": expires_at,
        "iat": datetime.now(timezone.utc).timestamp(),
        "jti": str(uuid4()),
    }
    return jwt.encode(payload, RESELLER_JWT_SIGNING_KEY, algorithm=ALGORITHM), int(
        expires_delta.total_seconds()
    )


def _credentials_exception() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate reseller credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _decode_reseller_jwt(token: str) -> ResellerClaims:
    credentials_exception = _credentials_exception()
    try:
        payload = jwt.decode(
            token,
            RESELLER_JWT_SIGNING_KEY,
            algorithms=[ALGORITHM],
            audience=RESELLER_JWT_AUDIENCE,
            issuer=JWT_ISSUER,
            options={"require": JWT_REQUIRED_CLAIMS},
        )
        if payload.get("token_type") != "reseller_access":
            raise credentials_exception
        reseller_id = payload.get("sub")
        application_id = payload.get("application_id")
        if reseller_id is None or application_id is None:
            raise credentials_exception
        return ResellerClaims(
            reseller_id=UUID(reseller_id),
            application_id=UUID(application_id),
            scopes=set(access_tokens.ACTIVE_RESELLER_API_SCOPES),
            auth_mode="jwt",
        )
    except (InvalidTokenError, ValueError):
        raise credentials_exception


def _enforce_access_token_rate_limit(uow, token_hash: str) -> None:
    limit = config.RESELLER_TOKEN_RATE_LIMIT_PER_MINUTE
    if limit <= 0:
        return
    window = int(time.time() // 60)
    key = f"rageauth:reseller-access:{token_hash}:{window}"
    try:
        count = uow.redis_client.incr(key)
        if count == 1:
            uow.redis_client.expire(key, 90)
    except redis.RedisError:
        return
    if int(count) > limit:
        raise HTTPException(
            status_code=429,
            detail="Reseller token rate limit exceeded",
            headers={"Retry-After": "60"},
        )


async def get_reseller_claims(
    uow: SqlAlchemyUnitOfWork,
    request: Request,
    token: Annotated[str | None, Depends(oauth2_scheme)],
) -> ResellerClaims:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate reseller credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if getattr(request.state, "reseller_integration_endpoint_id", None):
        integration = await authenticate_integration_request(request, uow)
        return ResellerClaims(
            reseller_id=integration.reseller_id,
            application_id=integration.application_id,
            scopes=integration.scopes,
            token_id=integration.integration_id,
            auth_mode="integration",
        )
    if not token:
        raise credentials_exception
    if not access_tokens.is_access_token(token):
        return _decode_reseller_jwt(token)

    token_hash = access_tokens.hash_access_token(token)
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT
                        rat.id AS token_id,
                        rat.application_id,
                        rat.reseller_id,
                        rat.token_hash,
                        rat.scopes
                    FROM reseller_access_token rat
                    JOIN reseller r
                      ON r.application_id = rat.application_id
                     AND r.id = rat.reseller_id
                    WHERE rat.token_hash = :token_hash
                      AND rat.revoked_at IS NULL
                      AND (rat.expires_at IS NULL OR rat.expires_at > now())
                      AND r.is_active = true
                      AND r.is_token_only = true
                    """),
                {"token_hash": token_hash},
            )
            .mappings()
            .one_or_none()
        )
        if not row or not hmac.compare_digest(row["token_hash"], token_hash):
            raise credentials_exception
        try:
            scopes = set(access_tokens.effective_scopes(row["scopes"]))
        except ValueError:
            raise credentials_exception
        _enforce_access_token_rate_limit(uow, token_hash)
        uow.session.execute(
            text("""
                UPDATE reseller_access_token
                SET last_used_at = now(), updated_at = now()
                WHERE application_id = :application_id
                  AND id = :token_id
                  AND (
                      last_used_at IS NULL
                      OR last_used_at < now() - interval '1 minute'
                  )
                """),
            {
                "application_id": row["application_id"],
                "token_id": row["token_id"],
            },
        )
        uow.commit()
        return ResellerClaims(
            reseller_id=row["reseller_id"],
            application_id=row["application_id"],
            scopes=scopes,
            token_id=row["token_id"],
            auth_mode="access_token",
        )


AuthenticatedReseller = Annotated[ResellerClaims, Depends(get_reseller_claims)]


def _require_scope(claims: ResellerClaims, scope: str) -> None:
    if scope not in access_tokens.ACTIVE_RESELLER_API_SCOPES:
        raise HTTPException(
            status_code=403,
            detail="This reseller API operation is disabled by application policy",
        )
    if scope not in claims.scopes:
        raise HTTPException(
            status_code=403,
            detail=f"Reseller token is missing scope: {scope}",
        )


def _write_reseller_audit(
    uow,
    claims: ResellerClaims,
    action: str,
    target_type: str,
    target_id: UUID | None = None,
    metadata: dict | None = None,
) -> None:
    actor_type = {
        "access_token": "reseller_access_token",
        "integration": "reseller_integration",
    }.get(claims.auth_mode, "reseller")
    actor_id = str(claims.token_id or claims.reseller_id)
    audit_metadata = metadata or {}
    uow.session.execute(
        text("""
            INSERT INTO audit_log (
                id, application_id, actor_type, actor_id, action,
                target_type, target_id, metadata
            )
            VALUES (
                :id, :application_id, :actor_type, :actor_id, :action,
                :target_type, :target_id, CAST(:metadata AS jsonb)
            )
            """),
        {
            "id": uuid4(),
            "application_id": claims.application_id,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "action": action,
            "target_type": target_type,
            "target_id": str(target_id) if target_id else None,
            "metadata": json.dumps(audit_metadata),
        },
    )
    queue_audit_monitor_event(
        uow,
        application_id=str(claims.application_id),
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id else None,
        metadata=audit_metadata,
    )


def _load_active_reseller(uow: SqlAlchemyUnitOfWork, claims: ResellerClaims) -> dict:
    row = (
        uow.session.execute(
            text("""
                SELECT r.id, r.application_id, r.name,
                       CASE WHEN r.is_token_only THEN NULL ELSE r.username END AS username,
                       r.max_keys_total,
                       CASE
                         WHEN r.unlimited_access OR r.max_keys_total IS NULL THEN NULL
                         ELSE GREATEST(
                           r.max_keys_total - (
                             SELECT count(*)::int
                             FROM license l
                             WHERE l.application_id = r.application_id
                               AND l.reseller_id = r.id
                               AND l.is_deleted = false
                           ),
                           0
                         )
                       END AS remaining_keys,
                       r.balance_cents, r.unlimited_access
                FROM reseller r
                WHERE r.id = :reseller_id
                  AND r.application_id = :application_id
                  AND r.is_active = true
                """),
            {
                "reseller_id": claims.reseller_id,
                "application_id": claims.application_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if not row:
        raise HTTPException(status_code=401, detail="Reseller is disabled or missing")
    return dict(row)


def _default_seller_settings(application_id: UUID) -> dict:
    return {
        "application_id": application_id,
        "default_license_type_id": None,
        "max_keys_per_generation": None,
        "license_generation_cost_cents": 0,
        "allow_hwid_reset": True,
        "allow_add_time": True,
        "allow_view_user_hwid": True,
        "allow_view_user_ips": True,
    }


def _load_seller_settings(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    unlimited_access: bool = False,
) -> dict:
    row = (
        uow.session.execute(
            text("""
                SELECT application_id,
                       default_license_type_id,
                       max_keys_per_generation,
                       license_generation_cost_cents,
                       allow_hwid_reset,
                       allow_add_time,
                       allow_view_user_hwid,
                       allow_view_user_ips
                FROM seller_settings
                WHERE application_id = :application_id
                """),
            {"application_id": application_id},
        )
        .mappings()
        .one_or_none()
    )
    settings = dict(row) if row else _default_seller_settings(application_id)
    if unlimited_access:
        settings.update(
            {
                "max_keys_per_generation": None,
                "license_generation_cost_cents": 0,
                "allow_hwid_reset": True,
                "allow_add_time": True,
                "allow_view_user_hwid": True,
                "allow_view_user_ips": True,
            }
        )
    return settings


def _ensure_user_belongs_to_reseller(
    uow: SqlAlchemyUnitOfWork, claims: ResellerClaims, user_id: UUID
) -> None:
    row = uow.session.execute(
        text("""
            SELECT 1
            FROM "user" u
            JOIN membership m
              ON m.application_id = u.application_id
             AND m.user_id = u.id
            JOIN membership_license_adjustment mla
              ON mla.application_id = m.application_id
             AND mla.membership_id = m.id
             AND mla.revoked_at IS NULL
            JOIN license l
              ON l.application_id = mla.application_id
             AND l.id = mla.license_id
            WHERE u.application_id = :application_id
              AND u.id = :user_id
              AND u.is_deleted = false
              AND l.reseller_id = :reseller_id
              AND l.is_deleted = false
            LIMIT 1
            """),
        {
            "application_id": claims.application_id,
            "reseller_id": claims.reseller_id,
            "user_id": user_id,
        },
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail="User not found for reseller")


def _list_reseller_users(
    uow: SqlAlchemyUnitOfWork,
    claims: ResellerClaims,
    settings: dict | None = None,
) -> list[dict]:
    rows = (
        uow.session.execute(
            text("""
                SELECT
                  u.id,
                  CASE
                    WHEN u.credentials_type = 'license_code' THEN 'license-user-' || u.id::text
                    ELSE u.username
                  END AS username,
                  u.credentials_type,
                  u.allowed_number_of_devices,
                  u.allowed_number_of_simultaneous_sessions,
                  m.is_lifetime,
                  m.active_until,
                  (
                    m.frozen_at IS NOT NULL
                    OR bool_or(l.frozen_at IS NOT NULL)
                  ) AS is_frozen,
                  COALESCE(m.frozen_at, max(l.frozen_at)) AS frozen_at,
                  m.frozen_by_license_id,
                  (
                    m.frozen_at IS NULL
                    AND NOT bool_or(l.frozen_at IS NOT NULL)
                    AND (m.is_lifetime OR m.active_until >= now())
                  ) AS is_active,
                  CASE
                    WHEN m.is_lifetime THEN NULL
                    WHEN m.active_until IS NULL THEN 0
                    ELSE GREATEST(
                      0,
                      FLOOR(EXTRACT(EPOCH FROM (
                        m.active_until - COALESCE(
                          m.frozen_at,
                          max(l.frozen_at),
                          now()
                        )
                      )) / 60)
                    )::int
                  END AS minutes_left,
                  COALESCE(json_agg(DISTINCT d.hardware_id) FILTER (
                    WHERE d.hardware_id IS NOT NULL
                      AND d.hardware_id_reset_at IS NULL
                  ), '[]') AS hardware_ids,
                  COALESCE(json_agg(DISTINCT d.gpu_hardware_id) FILTER (WHERE d.gpu_hardware_id IS NOT NULL), '[]') AS gpu_hardware_ids,
                  COALESCE(json_agg(DISTINCT kip.ip_address) FILTER (WHERE kip.ip_address IS NOT NULL), '[]') AS ip_addresses,
                  max(kip.last_seen_at) AS last_seen_at,
                  count(DISTINCT l.id)::int AS reseller_license_count
                FROM "user" u
                JOIN membership m
                  ON m.application_id = u.application_id
                 AND m.user_id = u.id
                JOIN membership_license_adjustment mla
                  ON mla.application_id = m.application_id
                 AND mla.membership_id = m.id
                 AND mla.revoked_at IS NULL
                JOIN license l
                  ON l.application_id = mla.application_id
                 AND l.id = mla.license_id
                LEFT JOIN device d
                  ON d.application_id = u.application_id
                 AND d.user_id = u.id
                LEFT JOIN known_ip_address kip
                  ON kip.application_id = u.application_id
                 AND kip.user_id = u.id
                WHERE u.application_id = :application_id
                  AND u.is_deleted = false
                  AND l.reseller_id = :reseller_id
                  AND l.is_deleted = false
                GROUP BY
                  u.id,
                  u.credentials_type,
                  u.username,
                  u.allowed_number_of_devices,
                  u.allowed_number_of_simultaneous_sessions,
                  m.is_lifetime,
                  m.active_until,
                  m.frozen_at,
                  m.frozen_by_license_id
                ORDER BY last_seen_at DESC NULLS LAST, username ASC
                """),
            {
                "application_id": claims.application_id,
                "reseller_id": claims.reseller_id,
            },
        )
        .mappings()
        .all()
    )
    users = [dict(row) for row in rows]
    presence_by_user = get_users_presence(
        uow.redis_client,
        [user["id"] for user in users],
        application_id=claims.application_id,
    )
    for user in users:
        user.update(presence_by_user[str(user["id"])])
    if settings:
        if not settings["allow_view_user_hwid"]:
            for user in users:
                user["hardware_ids"] = []
                user["gpu_hardware_ids"] = []
        if not settings["allow_view_user_ips"]:
            for user in users:
                user["ip_addresses"] = []
    return users


def _load_reseller_license(
    uow: SqlAlchemyUnitOfWork,
    claims: ResellerClaims,
    license_id: UUID,
) -> dict:
    row = (
        uow.session.execute(
            text("""
                SELECT
                  l.id,
                  l.application_id,
                  l.code,
                  l.is_credentials_license,
                  l.limited_to_minutes,
                  l.note,
                  l.is_banned,
                  l.activated,
                  l.created_at,
                  l.license_type_id,
                  lt.name AS license_type_name,
                  l.reseller_id,
                  m.user_id AS activated_by_user_id,
                  m.active_until,
                  m.is_lifetime,
                  (m.frozen_at IS NOT NULL) AS membership_is_frozen,
                  (
                    l.frozen_at IS NOT NULL
                    OR COALESCE(m.frozen_by_license_id = l.id, false)
                  ) AS is_frozen,
                  COALESCE(l.frozen_at, m.frozen_at) AS frozen_at,
                  CASE
                    WHEN m.user_id IS NULL OR m.is_lifetime THEN NULL
                    WHEN m.active_until IS NULL THEN 0
                    ELSE GREATEST(
                      0,
                      FLOOR(EXTRACT(EPOCH FROM (
                        m.active_until - COALESCE(
                          m.frozen_at,
                          l.frozen_at,
                          now()
                        )
                      )))::bigint
                    )
                  END AS remaining_seconds,
                  ARRAY(
                    SELECT d.hardware_id
                    FROM device d
                    WHERE d.application_id = l.application_id
                      AND d.user_id = m.user_id
                      AND d.hardware_id_reset_at IS NULL
                    ORDER BY d.registered_at DESC
                  ) AS hardware_ids,
                  ARRAY(
                    SELECT d.gpu_hardware_id
                    FROM device d
                    WHERE d.application_id = l.application_id
                      AND d.user_id = m.user_id
                      AND d.gpu_hardware_id IS NOT NULL
                    ORDER BY d.registered_at DESC
                  ) AS gpu_hardware_ids,
                  ARRAY(
                    SELECT kip.ip_address
                    FROM known_ip_address kip
                    WHERE kip.application_id = l.application_id
                      AND kip.user_id = m.user_id
                    ORDER BY kip.last_seen_at DESC
                  ) AS ip_addresses
                FROM license l
                LEFT JOIN license_type lt
                  ON lt.application_id = l.application_id
                 AND lt.id = l.license_type_id
                LEFT JOIN membership_license_adjustment mla
                  ON mla.application_id = l.application_id
                 AND mla.license_id = l.id
                 AND mla.revoked_at IS NULL
                LEFT JOIN membership m
                  ON m.application_id = mla.application_id
                 AND m.id = mla.membership_id
                WHERE l.application_id = :application_id
                  AND l.id = :license_id
                  AND l.reseller_id = :reseller_id
                  AND l.is_deleted = false
                """),
            {
                "application_id": claims.application_id,
                "reseller_id": claims.reseller_id,
                "license_id": license_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Reseller license not found")
    return dict(row)


@router.post("/auth/token", status_code=200)
async def login(
    uow: SqlAlchemyUnitOfWork,
    password_hasher: PasswordHasher,
    data: ResellerLoginRequest,
    request: Request,
) -> ResellerToken:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT r.id, r.application_id, r.name, r.username, r.password,
                           r.max_keys_total,
                           CASE
                             WHEN r.unlimited_access OR r.max_keys_total IS NULL THEN NULL
                             ELSE GREATEST(
                               r.max_keys_total - (
                                 SELECT count(*)::int
                                 FROM license l
                                 WHERE l.application_id = r.application_id
                                   AND l.reseller_id = r.id
                                   AND l.is_deleted = false
                               ),
                               0
                             )
                           END AS remaining_keys,
                           r.balance_cents, r.unlimited_access
                    FROM reseller r
                    WHERE r.application_id = :application_id
                      AND r.username = :username
                      AND r.is_active = true
                      AND r.is_token_only = false
                    """),
                {
                    "application_id": data.application_id,
                    "username": data.username,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not row or not password_hasher.check_password(
            data.password, row["password"]
        ):
            emit_request_event(
                request,
                event_type="reseller_login_rejected",
                code="invalid_reseller_credentials",
                message="A reseller panel login attempt was rejected.",
                severity="warning",
                application_id=str(data.application_id),
                actor_type="reseller",
                actor_id=data.username,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect reseller username or password",
            )
        row = dict(row)

    access_token, expires_in = _create_access_token(row["id"], row["application_id"])
    emit_request_event(
        request,
        event_type="reseller_login_succeeded",
        code="reseller_login_succeeded",
        message="A reseller panel session was issued.",
        severity="info",
        application_id=str(row["application_id"]),
        actor_type="reseller",
        actor_id=str(row["id"]),
    )
    return ResellerToken(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
        reseller=ResellerPublic(
            id=row["id"],
            application_id=row["application_id"],
            name=row["name"],
            username=row["username"],
            max_keys_total=row["max_keys_total"],
            remaining_keys=row["remaining_keys"],
            balance_cents=row["balance_cents"],
            unlimited_access=row["unlimited_access"],
        ),
    )


@router.get("/me", status_code=200)
async def me(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> ResellerPublic:
    _require_scope(claims, access_tokens.PROFILE_READ)
    with uow:
        reseller = _load_active_reseller(uow, claims)
    return ResellerPublic(**reseller)


@router.get("/settings", status_code=200)
async def settings(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> SellerSettingsPublic:
    _require_scope(claims, access_tokens.PROFILE_READ)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
    return SellerSettingsPublic(**settings)


@router.get("/license_types", status_code=200)
async def list_license_types(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> list[dict]:
    _require_scope(claims, access_tokens.LICENSES_READ)
    with uow:
        _load_active_reseller(uow, claims)
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, description, limited_to_minutes,
                           is_credentials_license, is_active
                    FROM license_type
                    WHERE application_id = :application_id
                      AND is_active = true
                    ORDER BY created_at DESC
                    """),
                {"application_id": claims.application_id},
            )
            .mappings()
            .all()
        )
    return [dict(row) for row in rows]


@router.get("/licenses", status_code=200)
async def list_licenses(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> list[dict]:
    _require_scope(claims, access_tokens.LICENSES_READ)
    with uow:
        _load_active_reseller(uow, claims)
        rows = (
            uow.session.execute(
                text("""
                    SELECT
                      l.id,
                      l.application_id,
                      l.code,
                      l.is_credentials_license,
                      l.limited_to_minutes,
                      l.note,
                      l.is_banned,
                      l.activated,
                      l.created_at,
                      l.license_type_id,
                      lt.name AS license_type_name,
                      m.user_id AS activated_by_user_id,
                      m.active_until,
                      m.is_lifetime,
                      (m.frozen_at IS NOT NULL) AS membership_is_frozen,
                      (
                        l.frozen_at IS NOT NULL
                        OR COALESCE(m.frozen_by_license_id = l.id, false)
                      ) AS is_frozen,
                      COALESCE(l.frozen_at, m.frozen_at) AS frozen_at,
                      CASE
                        WHEN m.user_id IS NULL OR m.is_lifetime THEN NULL
                        WHEN m.active_until IS NULL THEN 0
                        ELSE GREATEST(
                          0,
                          FLOOR(EXTRACT(EPOCH FROM (
                            m.active_until - COALESCE(
                              m.frozen_at,
                              l.frozen_at,
                              now()
                            )
                          )))::bigint
                        )
                      END AS remaining_seconds
                    FROM license l
                    LEFT JOIN license_type lt
                      ON lt.application_id = l.application_id
                     AND lt.id = l.license_type_id
                    LEFT JOIN membership_license_adjustment mla
                      ON mla.application_id = l.application_id
                     AND mla.license_id = l.id
                     AND mla.revoked_at IS NULL
                    LEFT JOIN membership m
                      ON m.application_id = mla.application_id
                     AND m.id = mla.membership_id
                    WHERE l.application_id = :application_id
                      AND l.reseller_id = :reseller_id
                      AND l.is_deleted = false
                    ORDER BY l.created_at DESC
                    LIMIT 500
                    """),
                {
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                },
            )
            .mappings()
            .all()
        )
    return [dict(row) for row in rows]


@router.get("/licenses/{license_id}", status_code=200)
async def get_license(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
) -> dict:
    _require_scope(claims, access_tokens.LICENSES_READ)
    with uow:
        _load_active_reseller(uow, claims)
        return _load_reseller_license(uow, claims, license_id)


def _raise_freeze_error(error: Exception) -> None:
    if isinstance(error, service_exceptions.NotFoundException):
        raise HTTPException(404, "License not found")
    if isinstance(error, protection_exceptions.LicenseNotActivated):
        raise HTTPException(409, "License is not activated")
    if isinstance(error, protection_exceptions.MembershipAlreadyFrozen):
        raise HTTPException(409, "License is already frozen")
    if isinstance(error, protection_exceptions.MembershipNotFrozen):
        raise HTTPException(409, "License is not frozen")
    if isinstance(error, protection_exceptions.MembershipFrozenByAnotherLicense):
        raise HTTPException(409, "Membership was frozen by another license")
    if isinstance(error, protection_exceptions.InactiveMembership):
        raise HTTPException(409, "Expired licenses cannot be frozen")
    raise error


async def _set_license_frozen(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    claims: ResellerClaims,
    license_id: UUID,
    frozen: bool,
) -> dict:
    _require_scope(claims, access_tokens.LICENSES_MANAGE)
    with uow:
        _load_active_reseller(uow, claims)
        _load_reseller_license(uow, claims, license_id)
    command_type = commands.FreezeLicense if frozen else commands.UnfreezeLicense
    try:
        executor.handle(
            command_type(
                application_id=claims.application_id,
                license_id=license_id,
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
        _raise_freeze_error(error)
    with uow:
        license_data = _load_reseller_license(uow, claims, license_id)
        _write_reseller_audit(
            uow,
            claims,
            "license.freeze" if frozen else "license.unfreeze",
            "license",
            license_id,
        )
        uow.commit()
        return license_data


@router.post("/licenses/{license_id}/freeze", status_code=200)
async def freeze_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
) -> dict:
    return await _set_license_frozen(executor, uow, claims, license_id, True)


@router.post("/licenses/{license_id}/unfreeze", status_code=200)
async def unfreeze_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
) -> dict:
    return await _set_license_frozen(executor, uow, claims, license_id, False)


async def _set_license_banned(
    uow: SqlAlchemyUnitOfWork,
    claims: ResellerClaims,
    license_id: UUID,
    banned: bool,
    reason: str | None,
) -> dict:
    _require_scope(claims, access_tokens.LICENSES_MANAGE)
    with uow:
        handlers.lock_license_ban_transition(uow, claims.application_id)
        _load_active_reseller(uow, claims)
        _load_reseller_license(uow, claims, license_id)
        result = uow.session.execute(
            text("""
                UPDATE license
                SET is_banned = :banned, updated_at = now()
                WHERE application_id = :application_id
                  AND id = :license_id
                  AND reseller_id = :reseller_id
                  AND is_deleted = false
                """),
            {
                "application_id": claims.application_id,
                "reseller_id": claims.reseller_id,
                "license_id": license_id,
                "banned": banned,
            },
        )
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Reseller license not found")

        ban = uow.bans.get_by_type_and_identifier(
            claims.application_id,
            protection_model.BanType.LICENSE,
            str(license_id),
        )
        if banned:
            if ban is None:
                ban = protection_model.ban_license(
                    claims.application_id,
                    license_id,
                    reason,
                    protection_model.DecidedBy.ADMIN,
                )
                uow.bans.add(ban)
            elif not ban.is_active:
                ban.report(reason, protection_model.DecidedBy.ADMIN)
                uow.bans.add(ban)
            handlers.revoke_license_user_sessions(uow, claims.application_id, license_id)
        elif ban is not None and ban.is_active:
            ban.unban(reason, protection_model.DecidedBy.ADMIN)
            uow.bans.add(ban)

        _write_reseller_audit(
            uow,
            claims,
            "license.ban" if banned else "license.unban",
            "license",
            license_id,
            {"reason": reason},
        )
        uow.commit()

    with uow:
        return _load_reseller_license(uow, claims, license_id)


@router.post("/licenses/{license_id}/ban", status_code=200)
async def ban_license(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
    data: BanLicenseRequest,
) -> dict:
    return await _set_license_banned(uow, claims, license_id, True, data.reason)


@router.post("/licenses/{license_id}/unban", status_code=200)
async def unban_license(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
    data: BanLicenseRequest,
) -> dict:
    return await _set_license_banned(uow, claims, license_id, False, data.reason)


@router.post("/licenses/{license_id}/add-time", status_code=200)
async def add_license_time(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
    data: AddTimeRequest,
) -> dict:
    _require_scope(claims, access_tokens.USERS_ADD_TIME)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        if not settings["allow_add_time"]:
            raise HTTPException(status_code=403, detail="Add time is disabled")
        current = _load_reseller_license(uow, claims, license_id)
        application_gate_frozen_at = uow.session.execute(
            text("""
                SELECT license_gate_frozen_at
                FROM application
                WHERE id = :application_id
                """),
            {"application_id": claims.application_id},
        ).scalar_one_or_none()

    if current["is_lifetime"] or (
        not current["activated"] and current["limited_to_minutes"] is None
    ):
        raise HTTPException(
            status_code=409,
            detail="Cannot add time to a lifetime license",
        )

    if current["activated"]:
        user_id = current["activated_by_user_id"]
        if user_id is None:
            raise HTTPException(
                status_code=409,
                detail="Activated license user not found",
            )
        try:
            executor.handle(
                commands.AdminApiAdjustUserMembershipTime(
                    application_id=claims.application_id,
                    user_id=user_id,
                    adjustment_delta_minutes=data.minutes,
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
                detail="Only active memberships can receive time while the application gate is frozen",
            ) from error
    else:
        if application_gate_frozen_at is not None:
            raise HTTPException(
                status_code=409,
                detail="Unused licenses cannot receive time while the application gate is frozen",
            )
        with uow:
            gate_row = (
                uow.session.execute(
                    text("""
                        SELECT license_gate_frozen_at
                        FROM application
                        WHERE id = :application_id
                        FOR SHARE
                        """),
                    {"application_id": claims.application_id},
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
                      AND reseller_id = :reseller_id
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
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                    "license_id": license_id,
                    "minutes": data.minutes,
                },
            )
            if result.rowcount == 0:
                raise HTTPException(
                    status_code=409,
                    detail="License state changed; fetch it and retry",
                )
            uow.commit()

    with uow:
        updated = _load_reseller_license(uow, claims, license_id)
        _write_reseller_audit(
            uow,
            claims,
            "license.add_time",
            "license",
            license_id,
            {"minutes": data.minutes},
        )
        uow.commit()
        return updated


@router.post("/licenses/{license_id}/reset-hwid", status_code=204)
async def reset_license_hwid(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
) -> None:
    _require_scope(claims, access_tokens.USERS_RESET_HWID)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        if not settings["allow_hwid_reset"]:
            raise HTTPException(status_code=403, detail="HWID reset is disabled")
        license_data = _load_reseller_license(uow, claims, license_id)
        user_id = license_data["activated_by_user_id"]
        if user_id is None:
            raise HTTPException(status_code=409, detail="License is not activated")
        user = uow.users.get(user_id, claims.application_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        protection_model.revoke_all_user_sessions(user, uow.sessions)
        for device in list(user.registered_devices):
            user.unregister_device(device.id, uow.sessions)
        uow.users.add(user)
        _write_reseller_audit(
            uow,
            claims,
            "license.reset_hwid",
            "license",
            license_id,
            {"user_id": str(user_id)},
        )
        uow.commit()
    return None


@router.post("/licenses/{license_id}/reset-gpu-hwid", status_code=204)
async def reset_license_gpu_hwid(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
) -> None:
    _require_scope(claims, access_tokens.USERS_RESET_GPU_HWID)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        if not settings["allow_hwid_reset"]:
            raise HTTPException(status_code=403, detail="GPU HWID reset is disabled")
        license_data = _load_reseller_license(uow, claims, license_id)
        user_id = license_data["activated_by_user_id"]
        if user_id is None:
            raise HTTPException(status_code=409, detail="License is not activated")
        user = uow.users.get(user_id, claims.application_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        protection_model.revoke_all_user_sessions(user, uow.sessions)
        uow.session.execute(
            text("""
                UPDATE device
                SET gpu_hardware_id = NULL, updated_at = now()
                WHERE application_id = :application_id
                  AND user_id = :user_id
                  AND gpu_hardware_id IS NOT NULL
                """),
            {
                "application_id": claims.application_id,
                "user_id": user_id,
            },
        )
        _write_reseller_audit(
            uow,
            claims,
            "license.reset_gpu_hwid",
            "license",
            license_id,
            {"user_id": str(user_id)},
        )
        uow.commit()
    return None


@router.delete("/licenses/{license_id}", status_code=204)
async def delete_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    license_id: UUID,
    revoke_granted_time: bool = False,
) -> None:
    _require_scope(claims, access_tokens.LICENSES_MANAGE)
    with uow:
        _load_active_reseller(uow, claims)
        _load_reseller_license(uow, claims, license_id)
    try:
        executor.handle(
            commands.DeleteLicense(
                id=license_id,
                application_id=claims.application_id,
                revoke_granted_time=revoke_granted_time,
            )
        )
    except service_exceptions.NotFoundException as error:
        raise HTTPException(404, "License not found") from error
    with uow:
        _write_reseller_audit(
            uow,
            claims,
            "license.delete",
            "license",
            license_id,
            {"revoke_granted_time": revoke_granted_time},
        )
        uow.commit()
    return None


@router.post("/licenses/generate", status_code=200)
async def generate_licenses(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    data: GenerateLicensesRequest,
) -> dict:
    _require_scope(claims, access_tokens.LICENSES_GENERATE)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        uow.session.execute(
            text("""
                SELECT pg_advisory_xact_lock(
                    hashtextextended(CAST(:application_id AS text), 0)
                )
                """),
            {"application_id": claims.application_id},
        )
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        custom_duration = data.duration_minutes is not None or data.lifetime
        if custom_duration and not reseller["unlimited_access"]:
            raise HTTPException(
                status_code=403,
                detail="Custom durations require an unlimited reseller space",
            )
        if (
            not reseller["unlimited_access"]
            and settings["max_keys_per_generation"] is not None
            and data.count > settings["max_keys_per_generation"]
        ):
            raise HTTPException(
                status_code=409,
                detail="This generation exceeds the seller key count limit",
            )
        if custom_duration:
            type_row = {
                "id": None,
                "limited_to_minutes": (
                    None if data.lifetime else data.duration_minutes
                ),
                "is_credentials_license": True,
            }
        else:
            license_type_id = (
                data.license_type_id or settings["default_license_type_id"]
            )
            if license_type_id is None:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "license_type_id is required when no default license "
                        "type is configured"
                    ),
                )
            type_row = (
                uow.session.execute(
                    text("""
                        SELECT id, limited_to_minutes, is_credentials_license
                        FROM license_type
                        WHERE application_id = :application_id
                          AND id = :license_type_id
                          AND is_active = true
                        """),
                    {
                        "application_id": claims.application_id,
                        "license_type_id": license_type_id,
                    },
                )
                .mappings()
                .one_or_none()
            )
            if not type_row:
                raise HTTPException(status_code=404, detail="License type not found")

        if not reseller["unlimited_access"]:
            existing_count = uow.session.execute(
                text("""
                    SELECT count(*)::int
                    FROM license
                    WHERE application_id = :application_id
                      AND reseller_id = :reseller_id
                      AND is_deleted = false
                    """),
                {
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                },
            ).scalar_one()
            if (
                reseller["max_keys_total"] is not None
                and existing_count + data.count > reseller["max_keys_total"]
            ):
                raise HTTPException(
                    status_code=409,
                    detail="This reseller has reached the key generation limit",
                )

        total_cost_cents = (
            0
            if reseller["unlimited_access"]
            else settings["license_generation_cost_cents"] * data.count
        )
        if total_cost_cents > 0:
            result = uow.session.execute(
                text("""
                    UPDATE reseller
                    SET balance_cents = balance_cents - :total_cost_cents,
                        updated_at = now()
                    WHERE application_id = :application_id
                      AND id = :reseller_id
                      AND balance_cents >= :total_cost_cents
                    """),
                {
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                    "total_cost_cents": total_cost_cents,
                },
            )
            if result.rowcount == 0:
                raise HTTPException(
                    status_code=402,
                    detail="Insufficient reseller balance",
                )

        existing_codes = (
            uow.session.execute(
                text("""
                    SELECT code
                    FROM license
                    WHERE application_id = :application_id
                    """),
                {"application_id": claims.application_id},
            )
            .scalars()
            .all()
        )
        try:
            codes = license_codes.make_unique_license_codes(
                count=data.count,
                existing_codes=existing_codes,
                prefix=data.code_prefix,
                pattern=data.code_pattern,
                character_set_name=data.code_character_set,
            )
        except license_codes.LicenseCodeGenerationError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

        rows = [
            {
                "id": uuid4(),
                "application_id": claims.application_id,
                "code": code,
                "is_credentials_license": type_row["is_credentials_license"],
                "limited_to_minutes": type_row["limited_to_minutes"],
                "activated": False,
                "is_deleted": False,
                "license_type_id": type_row["id"],
                "reseller_id": claims.reseller_id,
                "note": data.note,
            }
            for code in codes
        ]
        uow.session.execute(
            text("""
                INSERT INTO license (
                  id,
                  application_id,
                  code,
                  is_credentials_license,
                  limited_to_minutes,
                  activated,
                  is_deleted,
                  license_type_id,
                  reseller_id,
                  note
                )
                VALUES (
                  :id,
                  :application_id,
                  :code,
                  :is_credentials_license,
                  :limited_to_minutes,
                  :activated,
                  :is_deleted,
                  :license_type_id,
                  :reseller_id,
                  :note
                )
                """),
            rows,
        )
        _write_reseller_audit(
            uow,
            claims,
            "license.generate",
            "license",
            metadata={
                "count": data.count,
                "license_type_id": str(type_row["id"]) if type_row["id"] else None,
                "duration_minutes": type_row["limited_to_minutes"],
                "lifetime": type_row["limited_to_minutes"] is None,
                "cost_cents": total_cost_cents,
            },
        )
        try:
            uow.commit()
        except IntegrityError as error:
            raise HTTPException(
                status_code=409,
                detail="A generated key collided; retry the generation request",
            ) from error

    return {"codes": codes, "count": len(codes), "cost_cents": total_cost_cents}


@router.get("/analytics", status_code=200)
async def analytics(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> dict:
    _require_scope(claims, access_tokens.ANALYTICS_READ)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        summary = (
            uow.session.execute(
                text("""
                    WITH reseller_users AS (
                      SELECT DISTINCT u.id
                      FROM "user" u
                      JOIN membership m ON m.application_id = u.application_id AND m.user_id = u.id
                      JOIN membership_license_adjustment mla ON mla.application_id = m.application_id AND mla.membership_id = m.id AND mla.revoked_at IS NULL
                      JOIN license l ON l.application_id = mla.application_id AND l.id = mla.license_id
                      WHERE u.application_id = :application_id
                        AND u.is_deleted = false
                        AND l.reseller_id = :reseller_id
                        AND l.is_deleted = false
                    )
                    SELECT
                      (SELECT count(*) FROM license WHERE application_id = :application_id AND reseller_id = :reseller_id AND is_deleted = false) AS total_licenses,
                      (SELECT count(*) FROM license WHERE application_id = :application_id AND reseller_id = :reseller_id AND activated = false AND is_deleted = false) AS unused_licenses,
                      (SELECT count(*) FROM license WHERE application_id = :application_id AND reseller_id = :reseller_id AND activated = true AND is_deleted = false) AS activated_licenses,
                      (SELECT count(*) FROM reseller_users) AS total_users,
                      (
                        SELECT count(*)
                        FROM reseller_users ru
                        JOIN membership m ON m.application_id = :application_id AND m.user_id = ru.id
                        WHERE m.frozen_at IS NULL
                          AND (m.is_lifetime OR m.active_until > now())
                      ) AS active_users
                    """),
                {
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                },
            )
            .mappings()
            .one()
        )
        daily = (
            uow.session.execute(
                text("""
                    WITH days AS (
                      SELECT generate_series(
                        date_trunc('day', now()) - interval '13 days',
                        date_trunc('day', now()),
                        interval '1 day'
                      ) AS day
                    )
                    SELECT
                      day::date AS date,
                      (SELECT count(*) FROM license l WHERE l.application_id = :application_id AND l.reseller_id = :reseller_id AND l.created_at >= day AND l.created_at < day + interval '1 day') AS licenses,
                      (
                        SELECT count(*)
                        FROM membership_license_adjustment mla
                        JOIN membership_adjustment ma ON ma.application_id = mla.application_id AND ma.id = mla.id
                        JOIN license l ON l.application_id = mla.application_id AND l.id = mla.license_id
                        WHERE mla.application_id = :application_id
                          AND l.reseller_id = :reseller_id
                          AND ma.occurred_at >= day
                          AND ma.occurred_at < day + interval '1 day'
                      ) AS activations
                    FROM days
                    ORDER BY day
                    """),
                {
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                },
            )
            .mappings()
            .all()
        )
        users = _list_reseller_users(uow, claims, settings)

    summary_data = dict(summary)
    summary_data.update(
        {
            "max_keys_total": reseller["max_keys_total"],
            "remaining_keys": reseller["remaining_keys"],
            "unlimited_keys": reseller["unlimited_access"],
        }
    )
    return {
        "summary": summary_data,
        "daily": [dict(row) for row in daily],
        "users": users,
    }


@router.get("/users", status_code=200)
async def users(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> list[dict]:
    _require_scope(claims, access_tokens.USERS_READ)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        return _list_reseller_users(uow, claims, settings)


@router.get("/users/{user_id}", status_code=200)
async def get_user(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    user_id: UUID,
) -> dict:
    _require_scope(claims, access_tokens.USERS_READ)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        _ensure_user_belongs_to_reseller(uow, claims, user_id)
        reseller_users = _list_reseller_users(uow, claims, settings)
        user = next((item for item in reseller_users if item["id"] == user_id), None)
    if not user:
        raise HTTPException(status_code=404, detail="User not found for reseller")
    return user


@router.post("/users/{user_id}/reset_hwid", status_code=204)
async def reset_hwid(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    user_id: UUID,
) -> None:
    _require_scope(claims, access_tokens.USERS_RESET_HWID)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        if not settings["allow_hwid_reset"]:
            raise HTTPException(status_code=403, detail="HWID reset is disabled")
        _ensure_user_belongs_to_reseller(uow, claims, user_id)
        user = uow.users.get(user_id, claims.application_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        for device in list(user.registered_devices):
            user.unregister_device(device.id, uow.sessions)
        uow.users.add(user)
        _write_reseller_audit(
            uow,
            claims,
            "user.reset_hwid",
            "user",
            user_id,
        )
        uow.commit()
    return None


@router.post("/users/{user_id}/reset_gpu_hwid", status_code=204)
async def reset_gpu_hwid(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    user_id: UUID,
) -> None:
    _require_scope(claims, access_tokens.USERS_RESET_GPU_HWID)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        if not settings["allow_hwid_reset"]:
            raise HTTPException(status_code=403, detail="GPU HWID reset is disabled")
        _ensure_user_belongs_to_reseller(uow, claims, user_id)
        user = uow.users.get(user_id, claims.application_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        protection_model.revoke_all_user_sessions(user, uow.sessions)
        uow.session.execute(
            text("""
                UPDATE device
                SET gpu_hardware_id = NULL, updated_at = now()
                WHERE application_id = :application_id
                  AND user_id = :user_id
                  AND gpu_hardware_id IS NOT NULL
                """),
            {
                "application_id": claims.application_id,
                "user_id": user_id,
            },
        )
        _write_reseller_audit(
            uow,
            claims,
            "user.reset_gpu_hwid",
            "user",
            user_id,
        )
        uow.commit()
    return None


@router.post("/users/{user_id}/add_time", status_code=200)
async def add_time(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    user_id: UUID,
    data: AddTimeRequest,
) -> dict:
    _require_scope(claims, access_tokens.USERS_ADD_TIME)
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        if not settings["allow_add_time"]:
            raise HTTPException(status_code=403, detail="Add time is disabled")
        _ensure_user_belongs_to_reseller(uow, claims, user_id)

    try:
        executor.handle(
            commands.AdminApiAdjustUserMembershipTime(
                application_id=claims.application_id,
                user_id=user_id,
                adjustment_delta_minutes=data.minutes,
            )
        )
    except service_exceptions.NotFoundException:
        raise HTTPException(status_code=404, detail="User not found")
    except protection_exceptions.NoUpgradePossible:
        raise HTTPException(
            status_code=409,
            detail="Cannot add time to a lifetime membership",
        )
    except protection_exceptions.LicenseGateAdjustmentNotAllowed:
        raise HTTPException(
            status_code=409,
            detail="Only active memberships can receive time while the application gate is frozen",
        )

    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(
            uow, claims.application_id, reseller["unlimited_access"]
        )
        _ensure_user_belongs_to_reseller(uow, claims, user_id)
        users = _list_reseller_users(uow, claims, settings)
        user = next((row for row in users if row["id"] == user_id), None)
        _write_reseller_audit(
            uow,
            claims,
            "user.add_time",
            "user",
            user_id,
            {"minutes": data.minutes},
        )
        uow.commit()
    return {"user": user}
