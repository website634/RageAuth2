import json
import math
from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, text

from authgate import config
from authgate.adapters.orm import application_table, license_table
from authgate.domain.protection import model as protection_model
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork
from authgate.monitoring import queue_audit_monitor_event

from .dependencies import AuthenticatedWebsiteHwidActor

router = APIRouter(tags=["Website HWID reset"])
AUDIT_ACTION = "website_api.license.reset_machine_hwid"


class HwidResetRequest(BaseModel):
    license_code: str = Field(min_length=1, max_length=64)
    application_id: UUID | None = None

    @field_validator("license_code")
    @classmethod
    def strip_license_code(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("license_code cannot be empty")
        return value


class HwidResetResponse(BaseModel):
    success: bool
    application_id: UUID
    application_name: str
    license_id: UUID
    machine_hwid_reset_pending: bool
    gpu_hwid_preserved: bool
    devices_reset: int
    gpu_bound_devices: int
    already_pending: bool
    sessions_revoked: bool
    reset_at: datetime


def _client_ip(request: Request) -> str | None:
    if config.TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",", 1)[0].strip()
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else None


def _allowed_application_ids() -> tuple[UUID, ...]:
    return tuple(
        UUID(application_id)
        for application_id in config.WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS
    )


def _find_license(uow, data: HwidResetRequest):
    allowed_ids = _allowed_application_ids()
    if data.application_id is not None and data.application_id not in allowed_ids:
        raise HTTPException(status_code=404, detail="License not found")

    query = (
        select(
            license_table.c.id,
            license_table.c.application_id,
            license_table.c.activated,
            application_table.c.name.label("application_name"),
        )
        .join(
            application_table,
            application_table.c.id == license_table.c.application_id,
        )
        .where(
            license_table.c.code == data.license_code,
            license_table.c.application_id.in_(allowed_ids),
            license_table.c.is_deleted.is_(False),
        )
        .with_for_update(of=license_table)
    )
    if data.application_id is not None:
        query = query.where(license_table.c.application_id == data.application_id)

    matches = uow.session.execute(query).mappings().all()
    if not matches:
        raise HTTPException(status_code=404, detail="License not found")
    if len(matches) > 1:
        raise HTTPException(
            status_code=409,
            detail=(
                "This license code exists in more than one allowed application; "
                "send application_id to select the intended application"
            ),
        )
    return matches[0]


def _latest_reset_at(uow, application_id: UUID, license_id: UUID):
    return uow.session.execute(
        text("""
            SELECT created_at
            FROM audit_log
            WHERE application_id = :application_id
              AND action = :action
              AND target_type = 'license'
              AND target_id = :target_id
            ORDER BY created_at DESC
            LIMIT 1
            """),
        {
            "application_id": application_id,
            "action": AUDIT_ACTION,
            "target_id": str(license_id),
        },
    ).scalar_one_or_none()


def _write_audit(
    uow,
    request: Request,
    actor: AuthenticatedWebsiteHwidActor,
    application_id: UUID,
    license_id: UUID,
    user_id: UUID,
    devices_reset: int,
    gpu_bound_devices: int,
) -> None:
    audit_metadata = {
        "user_id": str(user_id),
        "devices_reset": devices_reset,
        "gpu_bound_devices": gpu_bound_devices,
        "gpu_hwid_changed": False,
    }
    ip_address = _client_ip(request)
    uow.session.execute(
        text("""
            INSERT INTO audit_log (
                id, application_id, actor_type, actor_id, action,
                target_type, target_id, metadata, ip_address
            )
            VALUES (
                :id, :application_id, 'website_api', :actor_id, :action,
                'license', :target_id, CAST(:metadata AS jsonb), :ip_address
            )
            """),
        {
            "id": uuid4(),
            "application_id": application_id,
            "actor_id": actor.fingerprint,
            "action": AUDIT_ACTION,
            "target_id": str(license_id),
            "metadata": json.dumps(audit_metadata),
            "ip_address": ip_address,
        },
    )
    queue_audit_monitor_event(
        uow,
        application_id=str(application_id),
        actor_type="website_api",
        actor_id=actor.fingerprint,
        action=AUDIT_ACTION,
        target_type="license",
        target_id=str(license_id),
        ip_address=ip_address,
        metadata=audit_metadata,
    )


@router.post("/hwid-reset", response_model=HwidResetResponse)
async def reset_machine_hwid(
    data: HwidResetRequest,
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    actor: AuthenticatedWebsiteHwidActor,
) -> HwidResetResponse:
    with uow:
        license_row = _find_license(uow, data)
        application_id = license_row["application_id"]
        license_id = license_row["id"]
        if not license_row["activated"]:
            raise HTTPException(
                status_code=409,
                detail="License exists but has no activated machine HWID",
            )

        user = uow.users.get_by_license_id(license_id, application_id)
        if not user:
            raise HTTPException(
                status_code=409,
                detail="License exists but has no activated user",
            )
        devices = list(user.registered_devices)
        if not devices:
            raise HTTPException(
                status_code=409,
                detail="License exists but has no registered machine HWID",
            )

        active_devices = [
            device for device in devices if not device.is_hardware_id_reset_pending
        ]
        gpu_bound_devices = sum(
            1 for device in devices if device.gpu_hardware_id is not None
        )
        if not active_devices:
            reset_at = max(device.hardware_id_reset_at for device in devices)
            return HwidResetResponse(
                success=True,
                application_id=application_id,
                application_name=license_row["application_name"],
                license_id=license_id,
                machine_hwid_reset_pending=True,
                gpu_hwid_preserved=True,
                devices_reset=0,
                gpu_bound_devices=gpu_bound_devices,
                already_pending=True,
                sessions_revoked=True,
                reset_at=reset_at,
            )

        now = datetime.now(UTC)
        latest_reset_at = _latest_reset_at(uow, application_id, license_id)
        if latest_reset_at is not None:
            elapsed = (now - latest_reset_at).total_seconds()
            cooldown = config.WEBSITE_HWID_RESET_COOLDOWN_SECONDS
            if elapsed < cooldown:
                retry_after = max(1, math.ceil(cooldown - elapsed))
                raise HTTPException(
                    status_code=429,
                    detail="This license was reset too recently",
                    headers={"Retry-After": str(retry_after)},
                )

        protection_model.revoke_all_user_sessions(user, uow.sessions)
        user.membership.invalidate_sessions(now)
        devices_reset = sum(
            1 for device in active_devices if device.mark_hardware_id_reset_pending(now)
        )
        uow.users.add(user)
        _write_audit(
            uow,
            request,
            actor,
            application_id,
            license_id,
            user.id,
            devices_reset,
            gpu_bound_devices,
        )
        uow.commit()

        response = HwidResetResponse(
            success=True,
            application_id=application_id,
            application_name=license_row["application_name"],
            license_id=license_id,
            machine_hwid_reset_pending=True,
            gpu_hwid_preserved=True,
            devices_reset=devices_reset,
            gpu_bound_devices=gpu_bound_devices,
            already_pending=False,
            sessions_revoked=True,
            reset_at=now,
        )
    return response
