"""Disposable PostgreSQL/Redis probe for Admin API license management."""

import asyncio
import os
from uuid import uuid4

import redis
from fastapi import HTTPException, Request
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from authgate import config
from authgate.adapters import orm
from authgate.adapters.password_hasher import PasslibHasher
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection import commands, factories
from authgate.domain.protection import model as protection_model
from authgate.entrypoints.fastapi.api.admin.license_management_endpoints import (
    AddLicenseTimeRequest,
    AssignLicensesToResellerRequest,
    BanLicenseRequest,
    GenerateLicensesRequest,
    HardResetLicenseRequest,
    add_license_time,
    assign_licenses_to_reseller,
    ban_license,
    delete_license,
    freeze_license,
    generate_licenses,
    get_license,
    get_license_by_code,
    hard_reset_license,
    list_licenses,
    reset_license_gpu_hwid,
    reset_license_hwid,
    unban_license,
    unfreeze_license,
)
from authgate.entrypoints.fastapi.api.admin.reseller_endpoints import (
    ResellerSpaceCreate,
    create_reseller_space,
)
from authgate.service_layer import handlers


def run(awaitable):
    return asyncio.run(awaitable)


def expect_status(status_code, awaitable):
    try:
        run(awaitable)
    except HTTPException as error:
        assert error.status_code == status_code
    else:
        raise AssertionError(f"Expected HTTP {status_code}")


def request(method="POST", path="/"):
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("rageauth.test", 443),
        }
    )


class DirectExecutor:
    def __init__(self, uow_factory):
        self.uow_factory = uow_factory

    def handle(self, command):
        mapping = {
            commands.GenerateLicensesInBulk: handlers.generate_licenses_in_bulk,
            commands.FreezeLicense: handlers.freeze_license,
            commands.UnfreezeLicense: handlers.unfreeze_license,
            commands.AdminApiAdjustUserMembershipTime: (
                handlers.admin_api_adjust_user_membership_time
            ),
            commands.DeleteLicense: handlers.delete_license,
        }
        return mapping[type(command)](command, self.uow_factory())


class FakeGatewayAdminClient:
    calls = []

    async def request(self, **kwargs):
        self.calls.append(kwargs)
        return {
            "success": True,
            "removed": True,
            "hardware_inventory_removed": True,
            "revoked_sessions": 1,
        }


def main():
    engine = create_engine(os.environ["RAGEAUTH_E2E_DATABASE_URI"])
    redis_client = redis.Redis.from_url(os.environ["RAGEAUTH_E2E_REDIS_URL"])
    redis_client.flushdb()
    orm.start_mappers()
    uow_factory = SqlAlchemyUnitOfWorkFactory(
        sessionmaker(engine, expire_on_commit=False),
        redis_client,
    )
    executor = DirectExecutor(uow_factory)

    application = factories.application_factory(uuid4(), "Admin License E2E", [])
    other_application = factories.application_factory(uuid4(), "Other App", [])
    with uow_factory() as uow:
        uow.applications.add(application)
        uow.applications.add(other_application)
        uow.commit()

    generated = run(
        generate_licenses(
            request(path="/licenses/generate"),
            executor,
            uow_factory(),
            application,
            GenerateLicensesRequest(
                count=3,
                duration_minutes=60,
                code_prefix="admin-",
                code_pattern="xxxx-xxxx-xxxx-xxxx",
                code_character_set="lower_alnum",
                note="admin api e2e",
            ),
        )
    )
    assert generated.count == 3
    assert len(set(generated.codes)) == 3
    assert generated.reseller_id is None

    reseller = run(
        create_reseller_space(
            uow_factory(),
            PasslibHasher(),
            application,
            ResellerSpaceCreate(name="Admin attribution E2E"),
        )
    )
    attributed = run(
        generate_licenses(
            request(path="/licenses/generate"),
            executor,
            uow_factory(),
            application,
            GenerateLicensesRequest(
                count=2,
                duration_minutes=1440,
                reseller_id=reseller.id,
                code_prefix="reseller-",
                code_pattern="xxxx-xxxx-xxxx-xxxx",
                note="native reseller attribution e2e",
            ),
        )
    )
    assert attributed.reseller_id == reseller.id
    assert len(attributed.codes) == 2
    attributed_detail = run(
        get_license_by_code(uow_factory(), application, attributed.codes[0])
    )
    assert attributed_detail.reseller_id == reseller.id
    assert attributed_detail.reseller_name == reseller.name

    attributed_page = run(
        list_licenses(
            uow_factory(),
            application,
            limit=100,
            offset=0,
            status_filter="all",
            search=None,
            reseller_id=reseller.id,
        )
    )
    assert {item.code for item in attributed_page.items} == set(attributed.codes)

    expect_status(
        404,
        generate_licenses(
            request(path="/licenses/generate"),
            executor,
            uow_factory(),
            application,
            GenerateLicensesRequest(
                count=1,
                lifetime=True,
                reseller_id=uuid4(),
            ),
        ),
    )

    assigned = run(
        assign_licenses_to_reseller(
            request(path="/licenses/assign-reseller"),
            uow_factory(),
            application,
            AssignLicensesToResellerRequest(
                reseller_id=reseller.id,
                codes=generated.codes[1:],
            ),
        )
    )
    assert assigned.assigned_count == 2
    assert assigned.already_assigned_count == 0
    assigned_again = run(
        assign_licenses_to_reseller(
            request(path="/licenses/assign-reseller"),
            uow_factory(),
            application,
            AssignLicensesToResellerRequest(
                reseller_id=reseller.id,
                codes=generated.codes[1:],
            ),
        )
    )
    assert assigned_again.assigned_count == 0
    assert assigned_again.already_assigned_count == 2

    other_reseller = run(
        create_reseller_space(
            uow_factory(),
            PasslibHasher(),
            application,
            ResellerSpaceCreate(name="Other attribution E2E"),
        )
    )
    expect_status(
        409,
        assign_licenses_to_reseller(
            request(path="/licenses/assign-reseller"),
            uow_factory(),
            application,
            AssignLicensesToResellerRequest(
                reseller_id=other_reseller.id,
                codes=[generated.codes[1]],
            ),
        ),
    )

    key = generated.codes[0]
    detail = run(get_license_by_code(uow_factory(), application, key))
    assert detail.status == "unused"
    assert detail.created_at is not None
    assert detail.expires_at is None
    assert detail.remaining_seconds == 3600
    assert detail.known_ip_addresses == []
    license_id = detail.id

    extended = run(
        add_license_time(
            request(path=f"/licenses/{license_id}/add-time"),
            executor,
            uow_factory(),
            application,
            license_id,
            AddLicenseTimeRequest(minutes=30),
        )
    )
    assert extended.limited_to_minutes == 90
    assert extended.remaining_seconds == 5400

    status, user_data = handlers.sign_up_with_license_code(
        commands.SignUpWithLicenseCode(
            application_id=application.id,
            code=key,
            ip_address="203.0.113.10",
            hardware_id="CPU-HWID-E2E",
            gpu_hardware_id="GPU-HWID-E2E",
        ),
        uow_factory(),
    )
    assert status == "success"
    user_id, _ = user_data

    with uow_factory() as uow:
        app = uow.applications.get(application.id)
        user = uow.users.get(user_id, application.id)
        session = protection_model.login(
            app,
            user,
            300,
            "203.0.113.10",
            "admin-license-e2e",
            protection_model.AuthMethod.TOKEN_AUTH,
            "CPU-HWID-E2E",
            "GPU-HWID-E2E",
            uow.sessions,
        )
        uow.sessions.add(session)
        uow.commit()

    active = run(get_license(uow_factory(), application, license_id))
    assert active.status == "active"
    assert active.activated is True
    assert active.activated_at is not None
    assert active.expires_at is not None
    assert active.user_id == user_id
    assert active.devices[0].hardware_id == "CPU-HWID-E2E"
    assert active.devices[0].gpu_hardware_id == "GPU-HWID-E2E"
    assert active.known_ip_addresses[0].ip_address == "203.0.113.10"
    assert active.online is True
    assert active.session_count == 1

    frozen = run(
        freeze_license(
            request(path=f"/licenses/{license_id}/freeze"),
            executor,
            uow_factory(),
            application,
            license_id,
        )
    )
    assert frozen.status == "frozen"
    assert frozen.is_frozen is True
    assert frozen.online is False

    unfrozen = run(
        unfreeze_license(
            request(path=f"/licenses/{license_id}/unfreeze"),
            executor,
            uow_factory(),
            application,
            license_id,
        )
    )
    before_add = unfrozen.remaining_seconds
    after_add = run(
        add_license_time(
            request(path=f"/licenses/{license_id}/add-time"),
            executor,
            uow_factory(),
            application,
            license_id,
            AddLicenseTimeRequest(minutes=60),
        )
    )
    assert after_add.remaining_seconds >= before_add + 3590

    with uow_factory() as uow:
        app = uow.applications.get(application.id)
        user = uow.users.get(user_id, application.id)
        session = protection_model.login(
            app,
            user,
            300,
            "203.0.113.10",
            "admin-license-e2e",
            protection_model.AuthMethod.TOKEN_AUTH,
            "CPU-HWID-E2E",
            "GPU-HWID-E2E",
            uow.sessions,
        )
        uow.sessions.add(session)
        uow.commit()

    banned = run(
        ban_license(
            request(path=f"/licenses/{license_id}/ban"),
            uow_factory(),
            application,
            license_id,
            BanLicenseRequest(reason="E2E ban"),
        )
    )
    assert banned.status == "banned"
    assert banned.is_banned is True
    assert banned.ban_reason == "E2E ban"
    assert banned.online is False
    with uow_factory() as uow:
        assert uow.sessions.get_active_sessions_for_user(user_id) == []

    unbanned = run(
        unban_license(
            request(path=f"/licenses/{license_id}/unban"),
            uow_factory(),
            application,
            license_id,
            BanLicenseRequest(reason="E2E unban"),
        )
    )
    assert unbanned.is_banned is False
    assert unbanned.status == "active"

    gpu_reset = run(
        reset_license_gpu_hwid(
            request(path=f"/licenses/{license_id}/reset-gpu-hwid"),
            uow_factory(),
            application,
            license_id,
        )
    )
    assert gpu_reset.devices[0].hardware_id == "CPU-HWID-E2E"
    assert gpu_reset.devices[0].gpu_hardware_id is None

    hwid_reset = run(
        reset_license_hwid(
            request(path=f"/licenses/{license_id}/reset-hwid"),
            uow_factory(),
            application,
            license_id,
        )
    )
    assert hwid_reset.devices == []

    config.V2_CONTROL_PLANE_ENABLED = True
    config.V2_LICENSE_HARD_RESET_ENABLED = True
    config.V2_APPLICATION_ID = str(application.id)
    import authgate.entrypoints.fastapi.api.admin.license_management_endpoints as license_endpoints

    license_endpoints.V2GatewayAdminClient = FakeGatewayAdminClient
    hard_reset = run(
        hard_reset_license(
            request(path=f"/licenses/{license_id}/hard-reset"),
            uow_factory(),
            application,
            license_id,
            HardResetLicenseRequest(
                confirmation="HARD_RESET",
                reason="E2E full activation reset",
            ),
        )
    )
    assert hard_reset.success is True
    assert hard_reset.changed is True
    assert hard_reset.previous_user_id == user_id
    assert hard_reset.gateway_sessions_revoked == 1
    assert hard_reset.gateway_binding_removed is True
    assert hard_reset.gateway_inventory_removed is True
    assert hard_reset.license.status == "unused"
    assert hard_reset.license.activated is False
    assert hard_reset.license.user_id is None
    assert hard_reset.license.devices == []
    assert hard_reset.license.known_ip_addresses == []
    assert hard_reset.license.limited_to_minutes == 90
    assert hard_reset.license.remaining_seconds == 5400
    assert FakeGatewayAdminClient.calls == [
        {
            "method": "DELETE",
            "path": f"/v2/device-bindings/{user_id}",
            "require_approval": True,
        }
    ]
    with uow_factory() as uow:
        assert uow.users.get(user_id, application.id) is None
        assert uow.sessions.get_active_sessions_for_user(user_id) == []
        current_activation_count = uow.session.execute(
            text("""
                SELECT count(*)
                FROM membership_license_adjustment
                WHERE application_id = :application_id
                  AND license_id = :license_id
                  AND revoked_at IS NULL
                """),
            {"application_id": application.id, "license_id": license_id},
        ).scalar_one()
        assert current_activation_count == 0

    status, second_user_data = handlers.sign_up_with_license_code(
        commands.SignUpWithLicenseCode(
            application_id=application.id,
            code=key,
            ip_address="203.0.113.11",
            hardware_id="CPU-HWID-E2E-SECOND",
            gpu_hardware_id="GPU-HWID-E2E-SECOND",
        ),
        uow_factory(),
    )
    assert status == "success"
    second_user_id, _ = second_user_data
    assert second_user_id != user_id
    reactivated = run(get_license(uow_factory(), application, license_id))
    assert reactivated.status == "active"
    assert reactivated.user_id == second_user_id
    assert reactivated.devices[0].hardware_id == "CPU-HWID-E2E-SECOND"
    with uow_factory() as uow:
        activation_counts = (
            uow.session.execute(
                text("""
                SELECT
                    count(*) FILTER (WHERE revoked_at IS NULL) AS current_count,
                    count(*) FILTER (WHERE revoked_at IS NOT NULL) AS revoked_count
                FROM membership_license_adjustment
                WHERE application_id = :application_id
                  AND license_id = :license_id
                """),
                {"application_id": application.id, "license_id": license_id},
            )
            .mappings()
            .one()
        )
        assert activation_counts["current_count"] == 1
        assert activation_counts["revoked_count"] == 1

    page = run(
        list_licenses(
            uow_factory(),
            application,
            limit=100,
            offset=0,
            status_filter="used",
            search=key,
            reseller_id=None,
        )
    )
    assert page.returned == 1
    assert page.items[0].id == license_id

    expect_status(404, get_license(uow_factory(), other_application, license_id))

    run(
        delete_license(
            request(method="DELETE", path=f"/licenses/{license_id}"),
            executor,
            uow_factory(),
            application,
            license_id,
            revoke_granted_time=False,
        )
    )
    expect_status(404, get_license(uow_factory(), application, license_id))

    with engine.connect() as connection:
        audit_rows = (
            connection.execute(
                text("""
                    SELECT action, metadata::text AS metadata
                    FROM audit_log
                    WHERE application_id = :application_id
                      AND actor_type = 'admin_api'
                      AND action LIKE 'admin_api.license.%'
                    ORDER BY created_at
                    """),
                {"application_id": application.id},
            )
            .mappings()
            .all()
        )
    assert len(audit_rows) >= 10
    assert any(row["action"] == "admin_api.license.hard_reset" for row in audit_rows)
    generation_audit = next(
        row for row in audit_rows if row["action"] == "admin_api.license.generate"
    )
    assert key not in generation_audit["metadata"]
    print("Admin API license management PostgreSQL/Redis E2E passed")


if __name__ == "__main__":
    main()
