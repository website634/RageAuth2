import json
import secrets
from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, PositiveInt, field_validator, model_validator
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from authgate.entrypoints.fastapi.api.reseller import access_tokens
from authgate.entrypoints.fastapi.dependencies import (
    PasswordHasher,
    SqlAlchemyUnitOfWork,
)
from authgate.monitoring import queue_audit_monitor_event

from .dependencies.auth import AuthenticatedApplication

router = APIRouter(prefix="/reseller-spaces", tags=["Reseller spaces"])


def _validate_expiry(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Token expiry must include a timezone")
    if value <= datetime.now(UTC):
        raise ValueError("Token expiry must be in the future")
    return value


class ResellerSpaceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    unlimited_access: bool = True
    max_keys_total: PositiveInt | None = None
    scopes: list[str] = Field(
        default_factory=lambda: sorted(access_tokens.ALL_RESELLER_SCOPES)
    )
    token_expires_at: datetime | None = None

    @field_validator("scopes")
    @classmethod
    def scopes_are_supported(cls, value: list[str]) -> list[str]:
        return access_tokens.validate_scopes(value)

    @field_validator("token_expires_at")
    @classmethod
    def expiry_is_valid(cls, value: datetime | None) -> datetime | None:
        return _validate_expiry(value)

    @model_validator(mode="after")
    def unlimited_has_no_total_limit(self):
        if self.unlimited_access and self.max_keys_total is not None:
            raise ValueError(
                "max_keys_total must be null when unlimited_access is enabled"
            )
        return self


class RotateResellerTokenRequest(BaseModel):
    scopes: list[str] | None = None
    token_expires_at: datetime | None = None

    @field_validator("scopes")
    @classmethod
    def scopes_are_supported(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return access_tokens.validate_scopes(value)

    @field_validator("token_expires_at")
    @classmethod
    def expiry_is_valid(cls, value: datetime | None) -> datetime | None:
        return _validate_expiry(value)


class ResellerSpace(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    is_active: bool
    unlimited_access: bool
    max_keys_total: int | None
    generated_licenses: int
    activated_licenses: int
    token_id: UUID | None
    token_prefix: str | None
    scopes: list[str] | None
    token_expires_at: datetime | None
    token_last_used_at: datetime | None
    token_created_at: datetime | None
    created_at: datetime


class CreatedResellerSpace(ResellerSpace):
    access_token: str
    token_type: str = "bearer"


_SPACE_SELECT = """
    SELECT
        r.id,
        r.application_id,
        r.name,
        r.is_active,
        r.unlimited_access,
        r.max_keys_total,
        r.created_at,
        (
            SELECT count(*)::int
            FROM license l
            WHERE l.application_id = r.application_id
              AND l.reseller_id = r.id
              AND l.is_deleted = false
        ) AS generated_licenses,
        (
            SELECT count(*)::int
            FROM license l
            WHERE l.application_id = r.application_id
              AND l.reseller_id = r.id
              AND l.activated = true
              AND l.is_deleted = false
        ) AS activated_licenses,
        token.id AS token_id,
        token.token_prefix,
        token.scopes,
        token.expires_at AS token_expires_at,
        token.last_used_at AS token_last_used_at,
        token.created_at AS token_created_at
    FROM reseller r
    LEFT JOIN LATERAL (
        SELECT id, token_prefix, scopes, expires_at, last_used_at, created_at
        FROM reseller_access_token rat
        WHERE rat.application_id = r.application_id
          AND rat.reseller_id = r.id
          AND rat.revoked_at IS NULL
        ORDER BY rat.created_at DESC
        LIMIT 1
    ) token ON true
"""


def _write_audit(
    uow,
    application_id: UUID,
    action: str,
    reseller_id: UUID,
    metadata: dict | None = None,
) -> None:
    audit_metadata = metadata or {}
    uow.session.execute(
        text("""
            INSERT INTO audit_log (
                id, application_id, actor_type, actor_id, action,
                target_type, target_id, metadata
            )
            VALUES (
                :id, :application_id, 'admin_api', :actor_id, :action,
                'reseller_space', :target_id, CAST(:metadata AS jsonb)
            )
            """),
        {
            "id": uuid4(),
            "application_id": application_id,
            "actor_id": str(application_id),
            "action": action,
            "target_id": str(reseller_id),
            "metadata": json.dumps(audit_metadata),
        },
    )
    queue_audit_monitor_event(
        uow,
        application_id=str(application_id),
        actor_type="admin_api",
        actor_id=str(application_id),
        action=action,
        target_type="reseller_space",
        target_id=str(reseller_id),
        metadata=audit_metadata,
    )


def _insert_token(
    uow,
    application_id: UUID,
    reseller_id: UUID,
    scopes: list[str],
    expires_at: datetime | None,
) -> str:
    token, token_hash, token_prefix = access_tokens.generate_access_token()
    uow.session.execute(
        text("""
            INSERT INTO reseller_access_token (
                id, application_id, reseller_id, token_hash,
                token_prefix, scopes, expires_at
            )
            VALUES (
                :id, :application_id, :reseller_id, :token_hash,
                :token_prefix, CAST(:scopes AS jsonb), :expires_at
            )
            """),
        {
            "id": uuid4(),
            "application_id": application_id,
            "reseller_id": reseller_id,
            "token_hash": token_hash,
            "token_prefix": token_prefix,
            "scopes": json.dumps(scopes),
            "expires_at": expires_at,
        },
    )
    return token


def _get_space_row(uow, application_id: UUID, reseller_id: UUID):
    return (
        uow.session.execute(
            text(_SPACE_SELECT + """
                WHERE r.application_id = :application_id
                  AND r.id = :reseller_id
                  AND r.is_token_only = true
                """),
            {
                "application_id": application_id,
                "reseller_id": reseller_id,
            },
        )
        .mappings()
        .one_or_none()
    )


@router.post("", status_code=201)
async def create_reseller_space(
    uow: SqlAlchemyUnitOfWork,
    password_hasher: PasswordHasher,
    authenticated_application: AuthenticatedApplication,
    data: ResellerSpaceCreate,
) -> CreatedResellerSpace:
    reseller_id = uuid4()
    username = f"space_{reseller_id.hex}"
    inaccessible_password = password_hasher.get_password_hash(secrets.token_urlsafe(48))
    with uow:
        try:
            uow.session.execute(
                text("""
                    INSERT INTO reseller (
                        id, application_id, name, username, password,
                        is_active, max_keys_total, balance_cents,
                        total_balance_added_cents, is_token_only,
                        unlimited_access
                    )
                    VALUES (
                        :id, :application_id, :name, :username, :password,
                        true, :max_keys_total, 0, 0, true, :unlimited_access
                    )
                    """),
                {
                    "id": reseller_id,
                    "application_id": authenticated_application.id,
                    "name": data.name,
                    "username": username,
                    "password": inaccessible_password,
                    "max_keys_total": data.max_keys_total,
                    "unlimited_access": data.unlimited_access,
                },
            )
            token = _insert_token(
                uow,
                authenticated_application.id,
                reseller_id,
                data.scopes,
                data.token_expires_at,
            )
            _write_audit(
                uow,
                authenticated_application.id,
                "reseller_space.create",
                reseller_id,
                {
                    "name": data.name,
                    "unlimited_access": data.unlimited_access,
                    "scopes": data.scopes,
                },
            )
            uow.commit()
        except IntegrityError as error:
            raise HTTPException(409, "Unable to create reseller space") from error

    space = await get_reseller_space(uow, authenticated_application, reseller_id)
    return CreatedResellerSpace(**space.model_dump(), access_token=token)


@router.get("", status_code=200)
async def list_reseller_spaces(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
) -> list[ResellerSpace]:
    with uow:
        rows = (
            uow.session.execute(
                text(_SPACE_SELECT + """
                    WHERE r.application_id = :application_id
                      AND r.is_token_only = true
                    ORDER BY r.created_at DESC
                    """),
                {"application_id": authenticated_application.id},
            )
            .mappings()
            .all()
        )
    return [ResellerSpace(**dict(row)) for row in rows]


@router.get("/{reseller_id}", status_code=200)
async def get_reseller_space(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
) -> ResellerSpace:
    with uow:
        row = _get_space_row(uow, authenticated_application.id, reseller_id)
    if not row:
        raise HTTPException(404, "Reseller space not found")
    return ResellerSpace(**dict(row))


@router.post("/{reseller_id}/rotate-token", status_code=200)
async def rotate_reseller_token(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
    data: RotateResellerTokenRequest,
) -> CreatedResellerSpace:
    with uow:
        reseller = (
            uow.session.execute(
                text("""
                    SELECT id
                    FROM reseller
                    WHERE application_id = :application_id
                      AND id = :reseller_id
                      AND is_token_only = true
                    FOR UPDATE
                    """),
                {
                    "application_id": authenticated_application.id,
                    "reseller_id": reseller_id,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not reseller:
            raise HTTPException(404, "Reseller space not found")
        current_scopes = uow.session.execute(
            text("""
                SELECT scopes
                FROM reseller_access_token
                WHERE application_id = :application_id
                  AND reseller_id = :reseller_id
                  AND revoked_at IS NULL
                FOR UPDATE
                """),
            {
                "application_id": authenticated_application.id,
                "reseller_id": reseller_id,
            },
        ).scalar_one_or_none()
        scopes = data.scopes or (
            list(current_scopes)
            if current_scopes
            else sorted(access_tokens.ALL_RESELLER_SCOPES)
        )
        uow.session.execute(
            text("""
                UPDATE reseller_access_token
                SET revoked_at = now(), updated_at = now()
                WHERE application_id = :application_id
                  AND reseller_id = :reseller_id
                  AND revoked_at IS NULL
                """),
            {
                "application_id": authenticated_application.id,
                "reseller_id": reseller_id,
            },
        )
        token = _insert_token(
            uow,
            authenticated_application.id,
            reseller_id,
            access_tokens.validate_scopes(scopes),
            data.token_expires_at,
        )
        _write_audit(
            uow,
            authenticated_application.id,
            "reseller_space.rotate_token",
            reseller_id,
            {"scopes": scopes},
        )
        uow.commit()

    space = await get_reseller_space(uow, authenticated_application, reseller_id)
    return CreatedResellerSpace(**space.model_dump(), access_token=token)


@router.post("/{reseller_id}/revoke-token", status_code=204)
async def revoke_reseller_token(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE reseller_access_token rat
                SET revoked_at = now(), updated_at = now()
                FROM reseller r
                WHERE rat.application_id = :application_id
                  AND rat.reseller_id = :reseller_id
                  AND rat.revoked_at IS NULL
                  AND r.application_id = rat.application_id
                  AND r.id = rat.reseller_id
                  AND r.is_token_only = true
                """),
            {
                "application_id": authenticated_application.id,
                "reseller_id": reseller_id,
            },
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Active reseller token not found")
        _write_audit(
            uow,
            authenticated_application.id,
            "reseller_space.revoke_token",
            reseller_id,
        )
        uow.commit()
    return None


@router.delete("/{reseller_id}", status_code=204)
async def disable_reseller_space(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE reseller
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id
                  AND id = :reseller_id
                  AND is_token_only = true
                """),
            {
                "application_id": authenticated_application.id,
                "reseller_id": reseller_id,
            },
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller space not found")
        uow.session.execute(
            text("""
                UPDATE reseller_access_token
                SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
                WHERE application_id = :application_id
                  AND reseller_id = :reseller_id
                """),
            {
                "application_id": authenticated_application.id,
                "reseller_id": reseller_id,
            },
        )
        _write_audit(
            uow,
            authenticated_application.id,
            "reseller_space.disable",
            reseller_id,
        )
        uow.commit()
    return None
