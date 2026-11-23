import ipaddress
import json
from datetime import datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from authgate import config
from authgate.entrypoints.fastapi.api.reseller import access_tokens
from authgate.entrypoints.fastapi.api.reseller.integration_auth import (
    IntegrationKeyMaterial,
    generate_integration_key_material,
    response_public_key_spki_b64url,
)
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork

from .dependencies.auth import AuthenticatedApplication
from .reseller_endpoints import _validate_expiry, _write_audit

router = APIRouter(prefix="/reseller-spaces", tags=["Reseller integrations"])


def _normalize_ip_cidrs(values: list[str]) -> list[str]:
    if len(values) > 32:
        raise ValueError("At most 32 allowed IP networks may be configured")
    normalized: list[str] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError as error:
            raise ValueError(f"Invalid IP network: {value}") from error
        canonical = str(network)
        if canonical not in normalized:
            normalized.append(canonical)
    return normalized


class ResellerIntegrationCreate(BaseModel):
    name: str = Field(default="Primary integration", min_length=1, max_length=100)
    scopes: list[str] = Field(
        default_factory=lambda: sorted(access_tokens.ALL_RESELLER_SCOPES)
    )
    allowed_ip_cidrs: list[str] = Field(default_factory=list)
    rate_limit_per_minute: int = Field(default=120, ge=1, le=1200)
    expires_at: datetime | None = None

    @field_validator("scopes")
    @classmethod
    def scopes_are_supported(cls, value: list[str]) -> list[str]:
        return access_tokens.validate_scopes(value)

    @field_validator("allowed_ip_cidrs")
    @classmethod
    def ip_networks_are_valid(cls, value: list[str]) -> list[str]:
        return _normalize_ip_cidrs(value)

    @field_validator("expires_at")
    @classmethod
    def expiry_is_valid(cls, value: datetime | None) -> datetime | None:
        return _validate_expiry(value)


class ResellerIntegrationRotate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    scopes: list[str] | None = None
    allowed_ip_cidrs: list[str] | None = None
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=1200)
    expires_at: datetime | None = None
    clear_expiry: bool = False
    rotate_endpoint_id: bool = False

    @field_validator("scopes")
    @classmethod
    def scopes_are_supported(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return access_tokens.validate_scopes(value)

    @field_validator("allowed_ip_cidrs")
    @classmethod
    def ip_networks_are_valid(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _normalize_ip_cidrs(value)

    @field_validator("expires_at")
    @classmethod
    def expiry_is_valid(cls, value: datetime | None) -> datetime | None:
        return _validate_expiry(value)

    @model_validator(mode="after")
    def expiry_options_do_not_conflict(self):
        if self.clear_expiry and self.expires_at is not None:
            raise ValueError("clear_expiry and expires_at cannot both be set")
        return self


class ResellerIntegrationPublic(BaseModel):
    id: UUID
    endpoint_id: UUID
    application_id: UUID
    reseller_id: UUID
    name: str
    endpoint_url: str
    documentation_url: str
    credential_type: str = "ed25519"
    request_key_fingerprint: str
    response_public_key_spki_b64url: str
    response_key_fingerprint: str
    scopes: list[str]
    allowed_ip_cidrs: list[str]
    rate_limit_per_minute: int
    signature_window_seconds: int
    expires_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ProvisionedResellerIntegration(ResellerIntegrationPublic):
    request_private_key_pkcs8_b64url: str
    private_key_displayed_once: bool = True


_INTEGRATION_SELECT = """
    SELECT
        rie.id,
        rie.endpoint_id,
        rie.application_id,
        rie.reseller_id,
        rie.name,
        rie.request_key_fingerprint,
        rie.response_public_key,
        rie.response_key_fingerprint,
        rie.scopes,
        rie.allowed_ip_cidrs,
        rie.rate_limit_per_minute,
        rie.expires_at,
        rie.last_used_at,
        rie.created_at,
        rie.updated_at
    FROM reseller_integration_endpoint rie
    JOIN reseller r
      ON r.application_id = rie.application_id
     AND r.id = rie.reseller_id
    WHERE rie.application_id = :application_id
      AND rie.reseller_id = :reseller_id
      AND rie.revoked_at IS NULL
      AND r.is_token_only = true
"""


def _endpoint_url(endpoint_id: UUID) -> str:
    return f"{config.RESELLER_INTEGRATION_PUBLIC_BASE_URL}/{endpoint_id}"


def _public_integration(row) -> ResellerIntegrationPublic:
    values = dict(row)
    response_public_key = bytes(values.pop("response_public_key"))
    values.update(
        endpoint_url=_endpoint_url(values["endpoint_id"]),
        documentation_url=config.RESELLER_INTEGRATION_DOCUMENTATION_URL,
        response_public_key_spki_b64url=response_public_key_spki_b64url(
            response_public_key
        ),
        signature_window_seconds=(config.RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS),
    )
    return ResellerIntegrationPublic(**values)


def _get_active_integration(uow, application_id: UUID, reseller_id: UUID):
    return (
        uow.session.execute(
            text(_INTEGRATION_SELECT),
            {"application_id": application_id, "reseller_id": reseller_id},
        )
        .mappings()
        .one_or_none()
    )


def _provisioned_response(
    row,
    material: IntegrationKeyMaterial,
) -> ProvisionedResellerIntegration:
    public = _public_integration(row)
    return ProvisionedResellerIntegration(
        **public.model_dump(),
        request_private_key_pkcs8_b64url=(material.request_private_key_pkcs8_b64url),
    )


@router.post("/{reseller_id}/integration", status_code=201)
async def create_reseller_integration(
    response: Response,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
    data: ResellerIntegrationCreate,
) -> ProvisionedResellerIntegration:
    integration_id = uuid4()
    endpoint_id = uuid4()
    material = generate_integration_key_material()
    with uow:
        reseller = (
            uow.session.execute(
                text("""
                    SELECT id
                    FROM reseller
                    WHERE application_id = :application_id
                      AND id = :reseller_id
                      AND is_token_only = true
                      AND is_active = true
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
            raise HTTPException(404, "Active reseller space not found")
        if _get_active_integration(uow, authenticated_application.id, reseller_id):
            raise HTTPException(
                409,
                "An active integration already exists; rotate it instead",
            )
        try:
            uow.session.execute(
                text("""
                    INSERT INTO reseller_integration_endpoint (
                        id, application_id, reseller_id, endpoint_id, name,
                        request_public_key, request_key_fingerprint,
                        response_public_key, response_private_key_encrypted,
                        response_key_fingerprint, scopes, allowed_ip_cidrs,
                        rate_limit_per_minute, expires_at
                    )
                    VALUES (
                        :id, :application_id, :reseller_id, :endpoint_id, :name,
                        :request_public_key, :request_key_fingerprint,
                        :response_public_key, :response_private_key_encrypted,
                        :response_key_fingerprint, CAST(:scopes AS jsonb),
                        CAST(:allowed_ip_cidrs AS jsonb), :rate_limit_per_minute,
                        :expires_at
                    )
                    """),
                {
                    "id": integration_id,
                    "application_id": authenticated_application.id,
                    "reseller_id": reseller_id,
                    "endpoint_id": endpoint_id,
                    "name": data.name,
                    "request_public_key": material.request_public_key,
                    "request_key_fingerprint": material.request_key_fingerprint,
                    "response_public_key": material.response_public_key,
                    "response_private_key_encrypted": (
                        material.response_private_key_encrypted
                    ),
                    "response_key_fingerprint": material.response_key_fingerprint,
                    "scopes": json.dumps(data.scopes),
                    "allowed_ip_cidrs": json.dumps(data.allowed_ip_cidrs),
                    "rate_limit_per_minute": data.rate_limit_per_minute,
                    "expires_at": data.expires_at,
                },
            )
            _write_audit(
                uow,
                authenticated_application.id,
                "reseller_integration.create",
                reseller_id,
                {
                    "integration_id": str(integration_id),
                    "endpoint_id": str(endpoint_id),
                    "request_key_fingerprint": material.request_key_fingerprint,
                    "response_key_fingerprint": material.response_key_fingerprint,
                    "scopes": data.scopes,
                    "allowed_ip_cidrs": data.allowed_ip_cidrs,
                    "rate_limit_per_minute": data.rate_limit_per_minute,
                },
            )
            uow.commit()
        except IntegrityError as error:
            raise HTTPException(409, "Unable to create reseller integration") from error

    with uow:
        row = _get_active_integration(uow, authenticated_application.id, reseller_id)
    if not row:
        raise HTTPException(500, "Created reseller integration is unavailable")
    response.headers["Cache-Control"] = "no-store"
    return _provisioned_response(row, material)


@router.get("/{reseller_id}/integration", status_code=200)
async def get_reseller_integration(
    response: Response,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
) -> ResellerIntegrationPublic:
    with uow:
        row = _get_active_integration(uow, authenticated_application.id, reseller_id)
    if not row:
        raise HTTPException(404, "Active reseller integration not found")
    response.headers["Cache-Control"] = "no-store"
    return _public_integration(row)


@router.post("/{reseller_id}/integration/rotate-key", status_code=200)
async def rotate_reseller_integration_key(
    response: Response,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
    data: ResellerIntegrationRotate,
) -> ProvisionedResellerIntegration:
    material = generate_integration_key_material()
    with uow:
        current = (
            uow.session.execute(
                text(_INTEGRATION_SELECT + " FOR UPDATE"),
                {
                    "application_id": authenticated_application.id,
                    "reseller_id": reseller_id,
                },
            )
            .mappings()
            .one_or_none()
        )
        if not current:
            raise HTTPException(404, "Active reseller integration not found")
        endpoint_id = uuid4() if data.rotate_endpoint_id else current["endpoint_id"]
        expires_at = (
            None
            if data.clear_expiry
            else (
                data.expires_at
                if data.expires_at is not None
                else current["expires_at"]
            )
        )
        scopes = data.scopes or list(current["scopes"])
        allowed_ip_cidrs = (
            data.allowed_ip_cidrs
            if data.allowed_ip_cidrs is not None
            else list(current["allowed_ip_cidrs"] or [])
        )
        rate_limit = (
            data.rate_limit_per_minute
            if data.rate_limit_per_minute is not None
            else current["rate_limit_per_minute"]
        )
        uow.session.execute(
            text("""
                UPDATE reseller_integration_endpoint
                SET endpoint_id = :endpoint_id,
                    name = :name,
                    request_public_key = :request_public_key,
                    request_key_fingerprint = :request_key_fingerprint,
                    response_public_key = :response_public_key,
                    response_private_key_encrypted = :response_private_key_encrypted,
                    response_key_fingerprint = :response_key_fingerprint,
                    scopes = CAST(:scopes AS jsonb),
                    allowed_ip_cidrs = CAST(:allowed_ip_cidrs AS jsonb),
                    rate_limit_per_minute = :rate_limit_per_minute,
                    expires_at = :expires_at,
                    last_used_at = NULL,
                    updated_at = now()
                WHERE application_id = :application_id
                  AND id = :integration_id
                  AND revoked_at IS NULL
                """),
            {
                "endpoint_id": endpoint_id,
                "name": data.name or current["name"],
                "request_public_key": material.request_public_key,
                "request_key_fingerprint": material.request_key_fingerprint,
                "response_public_key": material.response_public_key,
                "response_private_key_encrypted": (
                    material.response_private_key_encrypted
                ),
                "response_key_fingerprint": material.response_key_fingerprint,
                "scopes": json.dumps(scopes),
                "allowed_ip_cidrs": json.dumps(allowed_ip_cidrs),
                "rate_limit_per_minute": rate_limit,
                "expires_at": expires_at,
                "application_id": authenticated_application.id,
                "integration_id": current["id"],
            },
        )
        _write_audit(
            uow,
            authenticated_application.id,
            "reseller_integration.rotate_key",
            reseller_id,
            {
                "integration_id": str(current["id"]),
                "endpoint_id": str(endpoint_id),
                "endpoint_rotated": data.rotate_endpoint_id,
                "request_key_fingerprint": material.request_key_fingerprint,
                "response_key_fingerprint": material.response_key_fingerprint,
                "scopes": scopes,
                "allowed_ip_cidrs": allowed_ip_cidrs,
                "rate_limit_per_minute": rate_limit,
            },
        )
        uow.commit()

    with uow:
        row = _get_active_integration(uow, authenticated_application.id, reseller_id)
    if not row:
        raise HTTPException(500, "Rotated reseller integration is unavailable")
    response.headers["Cache-Control"] = "no-store"
    return _provisioned_response(row, material)


@router.delete("/{reseller_id}/integration", status_code=204)
async def revoke_reseller_integration(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    reseller_id: UUID,
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE reseller_integration_endpoint rie
                SET revoked_at = now(), updated_at = now()
                FROM reseller r
                WHERE rie.application_id = :application_id
                  AND rie.reseller_id = :reseller_id
                  AND rie.revoked_at IS NULL
                  AND r.application_id = rie.application_id
                  AND r.id = rie.reseller_id
                  AND r.is_token_only = true
                """),
            {
                "application_id": authenticated_application.id,
                "reseller_id": reseller_id,
            },
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Active reseller integration not found")
        _write_audit(
            uow,
            authenticated_application.id,
            "reseller_integration.revoke",
            reseller_id,
        )
        uow.commit()
    return None
