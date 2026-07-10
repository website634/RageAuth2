from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import UUID, uuid4

import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, Field, PositiveInt
from sqlalchemy import text

from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as protection_exceptions
from authgate.domain.protection import license_codes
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
from authgate.service_layer import exceptions as service_exceptions

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 12
RESELLER_LICENSE_CODE_PATTERN = "XXXXXXXXXXXXXXXXXXXXXXXX"

router = APIRouter()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/token")


class ResellerLoginRequest(BaseModel):
    application_id: UUID
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=1, max_length=255)


class ResellerPublic(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    username: str
    max_keys_total: int | None
    balance_cents: int


class ResellerToken(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    reseller: ResellerPublic


class ResellerClaims(BaseModel):
    reseller_id: UUID
    application_id: UUID


class GenerateLicensesRequest(BaseModel):
    license_type_id: UUID | None = None
    count: int = Field(ge=1, le=250)


class AddTimeRequest(BaseModel):
    minutes: PositiveInt = Field(le=525600)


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


async def get_reseller_claims(
    token: Annotated[str, Depends(oauth2_scheme)]
) -> ResellerClaims:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate reseller credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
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
        )
    except (InvalidTokenError, ValueError):
        raise credentials_exception


AuthenticatedReseller = Annotated[ResellerClaims, Depends(get_reseller_claims)]


def _load_active_reseller(
    uow: SqlAlchemyUnitOfWork, claims: ResellerClaims
) -> dict:
    row = (
        uow.session.execute(
            text(
                """
                SELECT id, application_id, name, username, max_keys_total
                     , balance_cents
                FROM reseller
                WHERE id = :reseller_id
                  AND application_id = :application_id
                  AND is_active = true
                """
            ),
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
    uow: SqlAlchemyUnitOfWork, application_id: UUID
) -> dict:
    row = (
        uow.session.execute(
            text(
                """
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
                """
            ),
            {"application_id": application_id},
        )
        .mappings()
        .one_or_none()
    )
    return dict(row) if row else _default_seller_settings(application_id)


def _ensure_user_belongs_to_reseller(
    uow: SqlAlchemyUnitOfWork, claims: ResellerClaims, user_id: UUID
) -> None:
    row = uow.session.execute(
        text(
            """
            SELECT 1
            FROM "user" u
            JOIN membership m
              ON m.application_id = u.application_id
             AND m.user_id = u.id
            JOIN membership_license_adjustment mla
              ON mla.application_id = m.application_id
             AND mla.membership_id = m.id
            JOIN license l
              ON l.application_id = mla.application_id
             AND l.id = mla.license_id
            WHERE u.application_id = :application_id
              AND u.id = :user_id
              AND u.is_deleted = false
              AND l.reseller_id = :reseller_id
              AND l.is_deleted = false
            LIMIT 1
            """
        ),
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
            text(
                """
                SELECT
                  u.id,
                  CASE
                    WHEN u.credentials_type = 'license_code' THEN u.license_code
                    ELSE u.username
                  END AS username,
                  u.credentials_type,
                  u.allowed_number_of_devices,
                  u.allowed_number_of_simultaneous_sessions,
                  m.is_lifetime,
                  m.active_until,
                  CASE
                    WHEN m.is_lifetime THEN NULL
                    WHEN m.active_until IS NULL THEN 0
                    ELSE GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (m.active_until - now())) / 60))::int
                  END AS minutes_left,
                  COALESCE(json_agg(DISTINCT d.hardware_id) FILTER (WHERE d.hardware_id IS NOT NULL), '[]') AS hardware_ids,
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
                  u.license_code,
                  u.allowed_number_of_devices,
                  u.allowed_number_of_simultaneous_sessions,
                  m.is_lifetime,
                  m.active_until
                ORDER BY last_seen_at DESC NULLS LAST, username ASC
                """
            ),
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


@router.post("/auth/token", status_code=200)
async def login(
    uow: SqlAlchemyUnitOfWork,
    password_hasher: PasswordHasher,
    data: ResellerLoginRequest,
) -> ResellerToken:
    with uow:
        row = (
            uow.session.execute(
                text(
                    """
                    SELECT id, application_id, name, username, password, max_keys_total, balance_cents
                    FROM reseller
                    WHERE application_id = :application_id
                      AND username = :username
                      AND is_active = true
                    """
                ),
                {
                    "application_id": data.application_id,
                    "username": data.username,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not row or not password_hasher.check_password(data.password, row["password"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect reseller username or password",
            )
        row = dict(row)

    access_token, expires_in = _create_access_token(row["id"], row["application_id"])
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
            balance_cents=row["balance_cents"],
        ),
    )


@router.get("/me", status_code=200)
async def me(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> ResellerPublic:
    with uow:
        reseller = _load_active_reseller(uow, claims)
    return ResellerPublic(**reseller)


@router.get("/settings", status_code=200)
async def settings(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> SellerSettingsPublic:
    with uow:
        _load_active_reseller(uow, claims)
        settings = _load_seller_settings(uow, claims.application_id)
    return SellerSettingsPublic(**settings)


@router.get("/license_types", status_code=200)
async def list_license_types(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> list[dict]:
    with uow:
        _load_active_reseller(uow, claims)
        rows = (
            uow.session.execute(
                text(
                    """
                    SELECT id, application_id, name, description, limited_to_minutes,
                           is_credentials_license, is_active
                    FROM license_type
                    WHERE application_id = :application_id
                      AND is_active = true
                    ORDER BY created_at DESC
                    """
                ),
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
    with uow:
        _load_active_reseller(uow, claims)
        rows = (
            uow.session.execute(
                text(
                    """
                    SELECT
                      l.id,
                      l.application_id,
                      l.code,
                      l.is_credentials_license,
                      l.limited_to_minutes,
                      l.activated,
                      l.created_at,
                      lt.name AS license_type_name,
                      m.user_id AS activated_by_user_id
                    FROM license l
                    LEFT JOIN license_type lt
                      ON lt.application_id = l.application_id
                     AND lt.id = l.license_type_id
                    LEFT JOIN membership_license_adjustment mla
                      ON mla.application_id = l.application_id
                     AND mla.license_id = l.id
                    LEFT JOIN membership m
                      ON m.application_id = mla.application_id
                     AND m.id = mla.membership_id
                    WHERE l.application_id = :application_id
                      AND l.reseller_id = :reseller_id
                      AND l.is_deleted = false
                    ORDER BY l.created_at DESC
                    LIMIT 500
                    """
                ),
                {
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                },
            )
            .mappings()
            .all()
        )
    return [dict(row) for row in rows]


@router.post("/licenses/generate", status_code=200)
async def generate_licenses(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    data: GenerateLicensesRequest,
) -> dict:
    with uow:
        reseller = _load_active_reseller(uow, claims)
        settings = _load_seller_settings(uow, claims.application_id)
        license_type_id = data.license_type_id or settings["default_license_type_id"]
        if license_type_id is None:
            raise HTTPException(
                status_code=422,
                detail="license_type_id is required when no default license type is configured",
            )
        if (
            settings["max_keys_per_generation"] is not None
            and data.count > settings["max_keys_per_generation"]
        ):
            raise HTTPException(
                status_code=409,
                detail="This generation exceeds the seller key count limit",
            )
        type_row = (
            uow.session.execute(
                text(
                    """
                    SELECT id, limited_to_minutes, is_credentials_license
                    FROM license_type
                    WHERE application_id = :application_id
                      AND id = :license_type_id
                      AND is_active = true
                    """
                ),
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

        existing_count = uow.session.execute(
            text(
                """
                SELECT count(*)::int
                FROM license
                WHERE application_id = :application_id
                  AND reseller_id = :reseller_id
                  AND is_deleted = false
                """
            ),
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

        total_cost_cents = settings["license_generation_cost_cents"] * data.count
        if total_cost_cents > 0:
            result = uow.session.execute(
                text(
                    """
                    UPDATE reseller
                    SET balance_cents = balance_cents - :total_cost_cents,
                        updated_at = now()
                    WHERE application_id = :application_id
                      AND id = :reseller_id
                      AND balance_cents >= :total_cost_cents
                    """
                ),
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
                text(
                    """
                    SELECT code
                    FROM license
                    WHERE application_id = :application_id
                    """
                ),
                {"application_id": claims.application_id},
            )
            .scalars()
            .all()
        )
        codes = license_codes.make_unique_license_codes(
            count=data.count,
            existing_codes=existing_codes,
            pattern=RESELLER_LICENSE_CODE_PATTERN,
            character_set_name="upper_alnum",
        )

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
            }
            for code in codes
        ]
        uow.session.execute(
            text(
                """
                INSERT INTO license (
                  id,
                  application_id,
                  code,
                  is_credentials_license,
                  limited_to_minutes,
                  activated,
                  is_deleted,
                  license_type_id,
                  reseller_id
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
                  :reseller_id
                )
                """
            ),
            rows,
        )
        uow.commit()

    return {"codes": codes, "count": len(codes), "cost_cents": total_cost_cents}


@router.get("/analytics", status_code=200)
async def analytics(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> dict:
    with uow:
        _load_active_reseller(uow, claims)
        settings = _load_seller_settings(uow, claims.application_id)
        summary = (
            uow.session.execute(
                text(
                    """
                    WITH reseller_users AS (
                      SELECT DISTINCT u.id
                      FROM "user" u
                      JOIN membership m ON m.application_id = u.application_id AND m.user_id = u.id
                      JOIN membership_license_adjustment mla ON mla.application_id = m.application_id AND mla.membership_id = m.id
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
                        WHERE m.is_lifetime OR m.active_until > now()
                      ) AS active_users
                    """
                ),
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
                text(
                    """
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
                    """
                ),
                {
                    "application_id": claims.application_id,
                    "reseller_id": claims.reseller_id,
                },
            )
            .mappings()
            .all()
        )
        users = _list_reseller_users(uow, claims, settings)

    return {
        "summary": dict(summary),
        "daily": [dict(row) for row in daily],
        "users": users,
    }


@router.get("/users", status_code=200)
async def users(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
) -> list[dict]:
    with uow:
        _load_active_reseller(uow, claims)
        settings = _load_seller_settings(uow, claims.application_id)
        return _list_reseller_users(uow, claims, settings)


@router.post("/users/{user_id}/reset_hwid", status_code=204)
async def reset_hwid(
    uow: SqlAlchemyUnitOfWork,
    claims: AuthenticatedReseller,
    user_id: UUID,
) -> None:
    with uow:
        _load_active_reseller(uow, claims)
        settings = _load_seller_settings(uow, claims.application_id)
        if not settings["allow_hwid_reset"]:
            raise HTTPException(status_code=403, detail="HWID reset is disabled")
        _ensure_user_belongs_to_reseller(uow, claims, user_id)
        user = uow.users.get(user_id, claims.application_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        for device in list(user.registered_devices):
            user.unregister_device(device.id, uow.sessions)
        uow.users.add(user)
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
    with uow:
        _load_active_reseller(uow, claims)
        settings = _load_seller_settings(uow, claims.application_id)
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

    with uow:
        _load_active_reseller(uow, claims)
        settings = _load_seller_settings(uow, claims.application_id)
        _ensure_user_belongs_to_reseller(uow, claims, user_id)
        users = _list_reseller_users(uow, claims, settings)
        user = next((row for row in users if row["id"] == user_id), None)
    return {"user": user}
