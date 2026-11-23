import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, PositiveInt
from sqlalchemy import text

from authgate import config
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as protection_exceptions
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork
from authgate.monitoring import queue_audit_monitor_event
from authgate.service_layer import exceptions as service_exceptions

from .dependencies.auth import AuthenticatedApplication

router = APIRouter(prefix="/licenses/gate", tags=["COD license gate"])


class LicenseGateStatus(BaseModel):
    application_id: UUID
    frozen: bool
    frozen_at: datetime | None
    updated_at: datetime | None
    revision: UUID | None
    frozen_duration_seconds: int
    total_licenses_covered: int
    active_licenses: int
    unused_licenses: int
    unused_licenses_frozen: int
    individually_frozen_licenses: int


class LicenseGateFreezeResult(LicenseGateStatus):
    changed: bool
    sessions_revoked: int
    session_revocation_deferred: bool


class LicenseGateUnfreezeResult(LicenseGateStatus):
    changed: bool
    finite_memberships_extended: int
    lifetime_memberships_skipped: int
    unused_licenses_adjusted: int


class AddFrozenLicenseTimeRequest(BaseModel):
    operation_id: UUID
    minutes: PositiveInt = Field(le=5256000)
    reason: str | None = Field(default=None, max_length=500)


class AddFrozenLicenseTimeResult(BaseModel):
    application_id: UUID
    operation_id: UUID
    revision: UUID
    minutes: int
    reason: str | None
    finite_memberships_extended: int
    lifetime_memberships_skipped: int
    unused_licenses_adjusted: int
    idempotent_replay: bool
    created_at: datetime


def _require_license_gate_access(application_id: UUID) -> None:
    if str(application_id) not in config.LICENSE_GATE_ALLOWED_APPLICATION_IDS:
        raise HTTPException(status_code=404, detail="Not found")


def _client_ip(request: Request) -> str | None:
    if config.TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",", 1)[0].strip()
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else None


def _write_gate_audit(
    uow: SqlAlchemyUnitOfWork,
    request: Request,
    application_id: UUID,
    action: str,
    metadata: dict,
) -> None:
    ip_address = _client_ip(request)
    with uow:
        uow.session.execute(
            text("""
                INSERT INTO audit_log (
                    id,
                    application_id,
                    actor_type,
                    actor_id,
                    action,
                    target_type,
                    target_id,
                    metadata,
                    ip_address
                )
                VALUES (
                    :id,
                    :application_id,
                    'admin_api',
                    :actor_id,
                    :action,
                    'application',
                    :target_id,
                    CAST(:metadata AS jsonb),
                    :ip_address
                )
                """),
            {
                "id": uuid4(),
                "application_id": application_id,
                "actor_id": str(application_id),
                "action": action,
                "target_id": str(application_id),
                "metadata": json.dumps(metadata),
                "ip_address": ip_address,
            },
        )
        queue_audit_monitor_event(
            uow,
            application_id=str(application_id),
            actor_type="admin_api",
            actor_id=str(application_id),
            action=action,
            target_type="application",
            target_id=str(application_id),
            ip_address=ip_address,
            metadata=metadata,
        )
        uow.commit()


def _get_gate_status(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
) -> dict:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT
                        app.id AS application_id,
                        (app.license_gate_frozen_at IS NOT NULL) AS frozen,
                        app.license_gate_frozen_at AS frozen_at,
                        app.license_gate_updated_at AS updated_at,
                        app.license_gate_revision AS revision,
                        CASE
                            WHEN app.license_gate_frozen_at IS NULL THEN 0
                            ELSE GREATEST(
                                0,
                                FLOOR(EXTRACT(EPOCH FROM (
                                    now() - app.license_gate_frozen_at
                                )))::bigint
                            )
                        END AS frozen_duration_seconds,
                        (
                            SELECT COUNT(*)::integer
                            FROM license l
                            WHERE l.application_id = app.id
                              AND l.is_deleted = false
                        ) AS total_licenses_covered,
                        CASE
                            WHEN app.license_gate_frozen_at IS NOT NULL THEN (
                                SELECT COUNT(*)::integer
                                FROM application_license_gate_membership snapshot
                                WHERE snapshot.application_id = app.id
                                  AND snapshot.gate_revision =
                                      app.license_gate_revision
                            )
                            ELSE (
                                SELECT COUNT(DISTINCT m.id)::integer
                                FROM membership m
                                JOIN "user" u
                                  ON u.application_id = m.application_id
                                 AND u.id = m.user_id
                                 AND u.is_deleted = false
                                JOIN membership_license_adjustment mla
                                  ON mla.application_id = m.application_id
                                 AND mla.membership_id = m.id
                                 AND mla.revoked_at IS NULL
                                JOIN license l
                                  ON l.application_id = mla.application_id
                                 AND l.id = mla.license_id
                                 AND l.activated = true
                                 AND l.is_deleted = false
                                 AND l.is_banned = false
                                WHERE m.application_id = app.id
                                  AND m.frozen_at IS NULL
                                  AND (
                                    m.is_lifetime = true
                                    OR m.active_until > now()
                                  )
                            )
                        END AS active_licenses,
                        (
                            SELECT COUNT(*)::integer
                            FROM license l
                            WHERE l.application_id = app.id
                              AND l.is_deleted = false
                              AND l.activated = false
                        ) AS unused_licenses,
                        (
                            SELECT COUNT(DISTINCT mla.license_id)::integer
                            FROM membership m
                            JOIN membership_license_adjustment mla
                              ON mla.application_id = m.application_id
                             AND mla.membership_id = m.id
                             AND mla.revoked_at IS NULL
                            WHERE m.application_id = app.id
                              AND m.frozen_at IS NOT NULL
                        ) AS individually_frozen_licenses
                    FROM application app
                    WHERE app.id = :application_id
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(status_code=404, detail="Application not found")
    status = dict(row)
    status["unused_licenses_frozen"] = (
        status["unused_licenses"] if status["frozen"] else 0
    )
    return status


def _execute_gate_command(executor: Executor, command):
    try:
        return executor.handle(command)
    except service_exceptions.NotFoundException as error:
        raise HTTPException(status_code=404, detail="Application not found") from error
    except protection_exceptions.LicenseGateNotFrozen as error:
        raise HTTPException(
            status_code=409,
            detail="The application license gate is not frozen",
        ) from error
    except protection_exceptions.LicenseGateAdjustmentNotAllowed as error:
        raise HTTPException(
            status_code=409,
            detail="Only finite licenses active when the gate froze can receive time",
        ) from error
    except protection_exceptions.LicenseGateOperationConflict as error:
        raise HTTPException(
            status_code=409,
            detail="operation_id was already used with different request data",
        ) from error


@router.get("", status_code=200)
async def get_license_gate(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
) -> LicenseGateStatus:
    _require_license_gate_access(authenticated_application.id)
    return LicenseGateStatus(**_get_gate_status(uow, authenticated_application.id))


@router.post("/freeze", status_code=200)
async def freeze_license_gate(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
) -> LicenseGateFreezeResult:
    application_id = authenticated_application.id
    _require_license_gate_access(application_id)
    result = _execute_gate_command(
        executor,
        commands.FreezeApplicationLicenseGate(application_id=application_id),
    )
    status = _get_gate_status(uow, application_id)
    payload = {
        **status,
        "changed": result["changed"],
        "sessions_revoked": result["sessions_revoked"],
        "session_revocation_deferred": result["session_revocation_deferred"],
    }
    _write_gate_audit(
        uow,
        request,
        application_id,
        "admin_api.application_license_gate.freeze",
        {
            "revision": str(payload["revision"]),
            "changed": payload["changed"],
            "active_licenses": payload["active_licenses"],
            "unused_licenses": payload["unused_licenses"],
            "sessions_revoked": payload["sessions_revoked"],
            "session_revocation_deferred": payload["session_revocation_deferred"],
        },
    )
    return LicenseGateFreezeResult(**payload)


@router.post("/unfreeze", status_code=200)
async def unfreeze_license_gate(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
) -> LicenseGateUnfreezeResult:
    application_id = authenticated_application.id
    _require_license_gate_access(application_id)
    result = _execute_gate_command(
        executor,
        commands.UnfreezeApplicationLicenseGate(application_id=application_id),
    )
    status = _get_gate_status(uow, application_id)
    payload = {
        **status,
        "changed": result["changed"],
        "frozen_duration_seconds": result["frozen_duration_seconds"],
        "finite_memberships_extended": result["finite_memberships_extended"],
        "lifetime_memberships_skipped": result["lifetime_memberships_skipped"],
        "unused_licenses_adjusted": result["unused_licenses_adjusted"],
    }
    _write_gate_audit(
        uow,
        request,
        application_id,
        "admin_api.application_license_gate.unfreeze",
        {
            "revision": str(payload["revision"]) if payload["revision"] else None,
            "changed": payload["changed"],
            "frozen_duration_seconds": payload["frozen_duration_seconds"],
            "finite_memberships_extended": payload["finite_memberships_extended"],
            "lifetime_memberships_skipped": payload["lifetime_memberships_skipped"],
            "unused_licenses_adjusted": 0,
        },
    )
    return LicenseGateUnfreezeResult(**payload)


@router.post("/add-time", status_code=200)
async def add_time_to_frozen_licenses(
    request: Request,
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: AddFrozenLicenseTimeRequest,
) -> AddFrozenLicenseTimeResult:
    application_id = authenticated_application.id
    _require_license_gate_access(application_id)
    result = _execute_gate_command(
        executor,
        commands.AddTimeToFrozenApplicationLicenses(
            application_id=application_id,
            operation_id=data.operation_id,
            minutes=data.minutes,
            reason=(data.reason or "").strip() or None,
        ),
    )
    _write_gate_audit(
        uow,
        request,
        application_id,
        "admin_api.application_license_gate.add_time",
        {
            "operation_id": str(result["operation_id"]),
            "revision": str(result["revision"]),
            "minutes": result["minutes"],
            "finite_memberships_extended": result["finite_memberships_extended"],
            "lifetime_memberships_skipped": result["lifetime_memberships_skipped"],
            "unused_licenses_adjusted": 0,
            "idempotent_replay": result["idempotent_replay"],
        },
    )
    return AddFrozenLicenseTimeResult(**result)
