from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import quote
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Response
from authgate.entrypoints.fastapi.api.ui_admin.public_configuration import read_public_deployment
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import text

from authgate import config
from authgate.entrypoints.fastapi.api.ui_admin.admin_accounts import (
    ScopedAdminStoreError,
)
from authgate.entrypoints.fastapi.api.ui_admin.dependencies.auth import CurrentAdmin
from authgate.entrypoints.fastapi.api.ui_admin.installed_software import (
    InstalledSoftwareRecord,
    InstalledSoftwareResult,
    extract_installed_software,
)
from authgate.entrypoints.fastapi.dependencies import (
    PasswordHasher,
    SqlAlchemyUnitOfWork,
)
from authgate.monitoring.discord_monitor import emit_monitor_event

from ..v2_gateway_client import (
    GatewayAdminError,
    V2GatewayAdminClient,
    verify_approver_credentials,
)

router = APIRouter(tags=["RageAuth V2 control plane"])
_USER_ID = re.compile(r"^[0-9A-Za-z._:-]{1,128}$")
_COMMAND_ID = re.compile(r"^[A-Za-z0-9_-]{32}$")
_SESSION_ID = re.compile(r"^[0-9a-f]{64}$")


class ApprovalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver_username: str = Field(min_length=1, max_length=128)
    approver_password: SecretStr = Field(min_length=8, max_length=256)


class LoaderStatusUpdate(ApprovalInput):
    status: Literal["online", "update"]
    title: str | None = Field(default=None, min_length=1, max_length=120)
    message: str | None = Field(default=None, max_length=2000)


class MaintenanceRestartCreate(ApprovalInput):
    user_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=120)
    message: str = Field(min_length=1, max_length=2000)
    countdown_seconds: int = Field(default=60, ge=30, le=300)
    expires_in_seconds: int = Field(default=300, ge=60, le=600)


class InstalledSoftwareLookup(ApprovalInput):
    lookup: str = Field(min_length=1, max_length=255)


class InstalledSoftwareLookupResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    success: bool
    user_id: str
    lookup_type: Literal["license_code", "license_id", "user_id"]
    license_id: str | None = None
    inventory_digest: str
    collection_profile: str
    last_collected_at: str
    retained_until: str
    discovered_count: int | None = None
    reported_count: int
    truncated: bool
    software: list[InstalledSoftwareRecord]


def _assert_application(application_id: str) -> None:
    if (
        not config.V2_CONTROL_PLANE_ENABLED
        or application_id.lower() != config.V2_APPLICATION_ID
    ):
        raise HTTPException(status_code=404, detail="Application not found")


def _assert_user_id(user_id: str) -> str:
    if not _USER_ID.fullmatch(user_id):
        raise HTTPException(status_code=422, detail="Invalid V2 user ID")
    return quote(user_id, safe="")


def _assert_command_id(command_id: str) -> str:
    if not _COMMAND_ID.fullmatch(command_id):
        raise HTTPException(status_code=422, detail="Invalid command ID")
    return command_id


def _resolve_installed_software_user(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
    lookup: str,
) -> tuple[str, Literal["license_code", "license_id", "user_id"], str | None]:
    normalized = lookup.strip()
    if not normalized or any(character in normalized for character in "\x00\r\n"):
        raise HTTPException(status_code=422, detail="Invalid license key or V2 ID")

    parsed_id = None
    try:
        parsed_id = str(UUID(normalized))
    except ValueError:
        pass

    with uow:
        if parsed_id:
            user = (
                uow.session.execute(
                    text("""
                        SELECT id
                        FROM "user"
                        WHERE application_id = :application_id
                          AND id = :lookup_id
                          AND is_deleted = false
                        LIMIT 1
                        """),
                    {"application_id": application_id, "lookup_id": parsed_id},
                )
                .mappings()
                .one_or_none()
            )
            if user:
                return str(user["id"]), "user_id", None

        if parsed_id:
            license_statement = text("""
                SELECT l.id AS license_id, l.code AS license_code, m.user_id
                FROM license l
                LEFT JOIN membership_license_adjustment mla
                  ON mla.application_id = l.application_id
                 AND mla.license_id = l.id
                 AND mla.revoked_at IS NULL
                LEFT JOIN membership m
                  ON m.application_id = mla.application_id
                 AND m.id = mla.membership_id
                WHERE l.application_id = :application_id
                  AND l.id = :lookup_id
                  AND l.is_deleted = false
                LIMIT 1
                """)
            license_parameters = {
                "application_id": application_id,
                "lookup_id": parsed_id,
            }
        else:
            license_statement = text("""
                SELECT l.id AS license_id, l.code AS license_code, m.user_id
                FROM license l
                LEFT JOIN membership_license_adjustment mla
                  ON mla.application_id = l.application_id
                 AND mla.license_id = l.id
                 AND mla.revoked_at IS NULL
                LEFT JOIN membership m
                  ON m.application_id = mla.application_id
                 AND m.id = mla.membership_id
                WHERE l.application_id = :application_id
                  AND l.code = :lookup
                  AND l.is_deleted = false
                LIMIT 1
                """)
            license_parameters = {
                "application_id": application_id,
                "lookup": normalized,
            }
        license_row = (
            uow.session.execute(
                license_statement,
                license_parameters,
            )
            .mappings()
            .one_or_none()
        )

        if license_row and license_row["user_id"]:
            return (
                str(license_row["user_id"]),
                "license_id" if parsed_id else "license_code",
                str(license_row["license_id"]),
            )

        credentials_code = (
            str(license_row["license_code"])
            if license_row and license_row["license_code"]
            else normalized if not parsed_id else None
        )
        if credentials_code:
            credentials_user = (
                uow.session.execute(
                    text("""
                        SELECT id
                        FROM "user"
                        WHERE application_id = :application_id
                          AND credentials_type = 'license_code'
                          AND license_code = :lookup
                          AND is_deleted = false
                        LIMIT 1
                        """),
                    {"application_id": application_id, "lookup": credentials_code},
                )
                .mappings()
                .one_or_none()
            )
            if credentials_user:
                return (
                    str(credentials_user["id"]),
                    "license_id" if parsed_id else "license_code",
                    str(license_row["license_id"]) if license_row else None,
                )

    if license_row:
        raise HTTPException(
            status_code=409,
            detail="This license has not been activated, so no device inventory exists",
        )
    raise HTTPException(status_code=404, detail="License key or V2 ID was not found")


async def _request(**kwargs):
    try:
        return await V2GatewayAdminClient().request(**kwargs)
    except GatewayAdminError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail={"code": error.code, "message": error.message},
        ) from error


def _verify_approval(
    approval: ApprovalInput,
    password_hasher: PasswordHasher,
    application_id: str,
    operation: str,
    current_admin,
) -> None:
    try:
        valid = verify_approver_credentials(
            username=approval.approver_username,
            password=approval.approver_password.get_secret_value(),
            application_id=application_id,
            actor_username=current_admin.username,
            password_hasher=password_hasher,
        )
    except ScopedAdminStoreError as error:
        raise HTTPException(
            status_code=503,
            detail="Independent administrator approval is temporarily unavailable",
        ) from error
    if not valid:
        emit_monitor_event(
            event_type="admin_rejected",
            code="v2_approver_credentials_rejected",
            message="Independent V2 administrator approval was rejected.",
            severity="warning",
            application_id=application_id,
            actor_type="v2_approver",
            actor_id=approval.approver_username,
            metadata={
                "operation": operation,
                "requesting_admin": current_admin.username,
            },
        )
        raise HTTPException(
            status_code=403,
            detail="Administrator re-authentication or independent approval failed",
        )
    approval_mode = (
        "primary_admin_step_up"
        if approval.approver_username.strip().casefold()
        == current_admin.username.strip().casefold()
        else "independent_administrator"
    )
    emit_monitor_event(
        event_type="admin_approval_succeeded",
        code="v2_sensitive_action_approved",
        message="A sensitive V2 administrator action was authorized.",
        severity="info",
        application_id=application_id,
        actor_type="v2_approver",
        actor_id=approval.approver_username.strip(),
        metadata={
            "operation": operation,
            "requesting_admin": current_admin.username,
            "approval_mode": approval_mode,
        },
    )


@router.get("/{application_id}/v2/overview")
async def get_overview(application_id: str):
    _assert_application(application_id)
    # The Rob Run admin bridge deliberately does not expose these features.
    supports_device_management = (
        application_id != "9f043da8-ad1e-4418-bff9-2e088d03e0a9"
    )
    sessions, bindings, security, loader = await asyncio.gather(
        _request(method="GET", path="/v2/sessions", query={"limit": 200}),
        _request(method="GET", path="/v2/device-bindings", query={"limit": 200}),
        _request(
            method="GET",
            path="/security-events",
            query={"limit": 25, "minutes": 60},
        ),
        _request(method="GET", path="/loader-status"),
    )
    inventories, commands = {}, {}
    if supports_device_management:
        inventories, commands = await asyncio.gather(
            _request(method="GET", path="/v2/hardware-inventory", query={"limit": 200}),
            _request(
                method="GET",
                path="/v2/maintenance-restarts",
                query={"limit": 100},
            ),
        )
    session_rows = sessions.get("sessions", [])
    binding_rows = bindings.get("bindings", [])
    inventory_rows = inventories.get("inventories", [])
    command_rows = commands.get("commands", [])
    return {
        "success": True,
        "counts": {
            "sessions": len(session_rows) if isinstance(session_rows, list) else 0,
            "online_sessions": (
                sum(
                    1
                    for row in session_rows
                    if isinstance(row, dict) and row.get("online") is True
                )
                if isinstance(session_rows, list)
                else 0
            ),
            "device_bindings": (
                len(binding_rows) if isinstance(binding_rows, list) else 0
            ),
            "inventories": (
                len(inventory_rows) if isinstance(inventory_rows, list) else 0
            ),
            "maintenance_commands": (
                len(command_rows) if isinstance(command_rows, list) else 0
            ),
        },
        "loader": loader,
        "security": security,
        "recent_sessions": session_rows[:8] if isinstance(session_rows, list) else [],
        "recent_commands": command_rows[:8] if isinstance(command_rows, list) else [],
    }


@router.get("/{application_id}/v2/sessions")
async def list_sessions(
    application_id: str,
    limit: int = Query(default=100, ge=1, le=500),
):
    _assert_application(application_id)
    return await _request(method="GET", path="/v2/sessions", query={"limit": limit})


@router.get("/{application_id}/v2/device-bindings")
async def list_device_bindings(
    application_id: str,
    limit: int = Query(default=100, ge=1, le=500),
):
    _assert_application(application_id)
    return await _request(
        method="GET", path="/v2/device-bindings", query={"limit": limit}
    )


@router.post("/{application_id}/v2/sessions/{session_id}/revoke")
async def revoke_session(
    application_id: str,
    session_id: str,
    approval: ApprovalInput,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    if not _SESSION_ID.fullmatch(session_id):
        raise HTTPException(status_code=422, detail="Invalid V2 session ID")
    _verify_approval(
        approval,
        password_hasher,
        application_id,
        "session_revoke",
        current_admin,
    )
    return await _request(
        method="DELETE",
        path=f"/v2/sessions/{session_id}",
        require_approval=True,
    )


@router.get("/{application_id}/v2/hardware-inventory")
async def list_hardware_inventory(
    application_id: str,
    limit: int = Query(default=100, ge=1, le=500),
):
    _assert_application(application_id)
    return await _request(
        method="GET", path="/v2/hardware-inventory", query={"limit": limit}
    )


@router.post("/{application_id}/v2/hardware-inventory/{user_id}/read")
async def read_hardware_inventory(
    application_id: str,
    user_id: str,
    approval: ApprovalInput,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    encoded_user_id = _assert_user_id(user_id)
    _verify_approval(
        approval,
        password_hasher,
        application_id,
        "hardware_inventory_read",
        current_admin,
    )
    return await _request(
        method="GET",
        path=f"/v2/hardware-inventory/{encoded_user_id}",
        require_approval=True,
    )


@router.post(
    "/{application_id}/v2/installed-software/read",
    response_model=InstalledSoftwareLookupResponse,
)
async def read_installed_software(
    application_id: str,
    data: InstalledSoftwareLookup,
    uow: SqlAlchemyUnitOfWork,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    _verify_approval(
        data,
        password_hasher,
        application_id,
        "installed_software_read",
        current_admin,
    )
    user_id, lookup_type, license_id = _resolve_installed_software_user(
        uow, application_id, data.lookup
    )
    encoded_user_id = _assert_user_id(user_id)
    response = await _request(
        method="GET",
        path=f"/v2/hardware-inventory/{encoded_user_id}",
        require_approval=True,
    )
    inventory = response.get("inventory") if isinstance(response, dict) else None
    if not isinstance(inventory, dict):
        raise HTTPException(
            status_code=502, detail="V2 inventory returned an invalid response"
        )
    extracted: InstalledSoftwareResult = extract_installed_software(
        inventory.get("items")
    )
    return InstalledSoftwareLookupResponse(
        success=True,
        user_id=user_id,
        lookup_type=lookup_type,
        license_id=license_id,
        inventory_digest=str(inventory.get("inventory_digest", "")),
        collection_profile=str(inventory.get("collection_profile", "hardware")),
        last_collected_at=str(inventory.get("last_collected_at", "")),
        retained_until=str(inventory.get("retained_until", "")),
        discovered_count=extracted.discovered_count,
        reported_count=extracted.reported_count,
        truncated=extracted.truncated,
        software=extracted.software,
    )


@router.post("/{application_id}/v2/hardware-inventory/{user_id}/delete")
async def delete_hardware_inventory(
    application_id: str,
    user_id: str,
    approval: ApprovalInput,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    encoded_user_id = _assert_user_id(user_id)
    _verify_approval(
        approval,
        password_hasher,
        application_id,
        "hardware_inventory_delete",
        current_admin,
    )
    return await _request(
        method="DELETE",
        path=f"/v2/hardware-inventory/{encoded_user_id}",
        require_approval=True,
    )


@router.post("/{application_id}/v2/device-bindings/{user_id}/reset")
async def reset_device_binding(
    application_id: str,
    user_id: str,
    approval: ApprovalInput,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    encoded_user_id = _assert_user_id(user_id)
    _verify_approval(
        approval,
        password_hasher,
        application_id,
        "device_binding_reset",
        current_admin,
    )
    return await _request(
        method="DELETE",
        path=f"/v2/device-bindings/{encoded_user_id}",
        require_approval=True,
    )


@router.get("/{application_id}/v2/security-events")
async def list_security_events(
    application_id: str,
    limit: int = Query(default=50, ge=1, le=500),
    minutes: int = Query(default=60, ge=1, le=10080),
):
    _assert_application(application_id)
    return await _request(
        method="GET",
        path="/security-events",
        query={"limit": limit, "minutes": minutes},
    )


@router.get("/{application_id}/v2/maintenance-restarts")
async def list_maintenance_restarts(
    application_id: str,
    limit: int = Query(default=100, ge=1, le=500),
):
    _assert_application(application_id)
    return await _request(
        method="GET",
        path="/v2/maintenance-restarts",
        query={"limit": limit},
    )


@router.post("/{application_id}/v2/maintenance-restarts")
async def create_maintenance_restart(
    application_id: str,
    data: MaintenanceRestartCreate,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    _assert_user_id(data.user_id)
    _verify_approval(
        data,
        password_hasher,
        application_id,
        "maintenance_restart_command",
        current_admin,
    )
    return await _request(
        method="POST",
        path="/v2/maintenance-restarts",
        payload={
            "user_id": data.user_id,
            "title": data.title,
            "message": data.message,
            "countdown_seconds": data.countdown_seconds,
            "expires_in_seconds": data.expires_in_seconds,
        },
        require_approval=True,
    )


@router.post("/{application_id}/v2/maintenance-restarts/{command_id}/cancel")
async def cancel_maintenance_restart(
    application_id: str,
    command_id: str,
    approval: ApprovalInput,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    command_id = _assert_command_id(command_id)
    _verify_approval(
        approval,
        password_hasher,
        application_id,
        "maintenance_restart_cancel",
        current_admin,
    )
    return await _request(
        method="DELETE",
        path=f"/v2/maintenance-restarts/{command_id}",
        require_approval=True,
    )


@router.get("/{application_id}/v2/loader-status")
async def get_loader_status(application_id: str):
    _assert_application(application_id)
    return await _request(method="GET", path="/loader-status")


@router.get("/{application_id}/v2/public-configuration")
async def get_public_configuration(application_id: str, response: Response):
    _assert_application(application_id)
    response.headers["Cache-Control"] = "no-store"
    try:
        deployment = read_public_deployment(application_id)
    except (OSError, ValueError):
        raise HTTPException(503, "Public SDK configuration is not available for this application") from None
    live = await _request(method="GET", path="/v2/public-configuration")
    if live.get("application_id") != application_id or not re.fullmatch(r"[A-Za-z0-9_-]{43}", live.get("server_public_key", "")) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", live.get("signing_key_id", "")):
        raise HTTPException(502, "Gateway public configuration could not be verified")
    versions = live.get("allowed_loader_versions", [])
    if not isinstance(versions, list) or deployment["loader_version"] not in versions:
        raise HTTPException(503, "The published loader version is no longer accepted by the gateway")
    loader_status = await _request(method="GET", path="/loader-status")
    return {**deployment, "signing_key_id": live["signing_key_id"], "server_public_key": live["server_public_key"],
            "allowed_loader_versions": versions, "loader_status": loader_status,
            "checked_at": datetime.now(timezone.utc).isoformat()}


@router.put("/{application_id}/v2/loader-status")
async def update_loader_status(
    application_id: str,
    data: LoaderStatusUpdate,
    password_hasher: PasswordHasher,
    current_admin: CurrentAdmin,
):
    _assert_application(application_id)
    _verify_approval(
        data,
        password_hasher,
        application_id,
        "loader_status_update",
        current_admin,
    )
    payload = {"status": data.status}
    if data.title is not None:
        payload["title"] = data.title
    if data.message is not None:
        payload["message"] = data.message
    return await _request(
        method="PUT",
        path="/loader-status",
        payload=payload,
        require_approval=True,
    )
