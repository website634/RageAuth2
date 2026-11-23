"""Disposable PostgreSQL/Redis probe for cross-application machine-HWID reset."""

import asyncio
import os
from uuid import UUID, uuid4

import redis
from fastapi import Request
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from authgate import config
from authgate.adapters import orm
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection import commands, exceptions, factories
from authgate.domain.protection import model as protection_model
from authgate.entrypoints.fastapi.api.website_hwid.dependencies import (
    WebsiteHwidActor,
)
from authgate.entrypoints.fastapi.api.website_hwid.endpoints import (
    HwidResetRequest,
    reset_machine_hwid,
)
from authgate.service_layer import handlers

APPLICATION_IDS = (
    UUID("715ee98d-a971-49e7-a933-8a43bfe8ee43"),
    UUID("53dade4b-57de-412c-9cb7-4538d90085c5"),
)


def run(awaitable):
    return asyncio.run(awaitable)


def request():
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/api/website/hwid-reset",
            "raw_path": b"/api/website/hwid-reset",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("api.ragebyte.xyz", 443),
        }
    )


def cleanup(uow_factory, application_id, license_id, user_id):
    with uow_factory() as uow:
        user = uow.users.get(user_id, application_id)
        if user:
            protection_model.revoke_all_user_sessions(user, uow.sessions)
        adjustment_ids = (
            uow.session.execute(
                text("""
                SELECT id
                FROM membership_license_adjustment
                WHERE application_id = :application_id
                  AND license_id = :license_id
                """),
                {"application_id": application_id, "license_id": license_id},
            )
            .scalars()
            .all()
        )
        uow.session.execute(
            text("""
                DELETE FROM audit_log
                WHERE application_id = :application_id
                  AND target_type = 'license'
                  AND target_id = :license_id
                """),
            {"application_id": application_id, "license_id": str(license_id)},
        )
        uow.session.execute(
            text(
                "DELETE FROM known_ip_address "
                "WHERE application_id = :application_id AND user_id = :user_id"
            ),
            {"application_id": application_id, "user_id": user_id},
        )
        uow.session.execute(
            text(
                "DELETE FROM device "
                "WHERE application_id = :application_id AND user_id = :user_id"
            ),
            {"application_id": application_id, "user_id": user_id},
        )
        uow.session.execute(
            text(
                "DELETE FROM membership_license_adjustment "
                "WHERE application_id = :application_id AND license_id = :license_id"
            ),
            {"application_id": application_id, "license_id": license_id},
        )
        if adjustment_ids:
            uow.session.execute(
                text(
                    "DELETE FROM membership_adjustment "
                    "WHERE application_id = :application_id AND id = ANY(:ids)"
                ),
                {"application_id": application_id, "ids": adjustment_ids},
            )
        uow.session.execute(
            text(
                "DELETE FROM membership "
                "WHERE application_id = :application_id AND user_id = :user_id"
            ),
            {"application_id": application_id, "user_id": user_id},
        )
        uow.session.execute(
            text(
                'DELETE FROM "user" '
                "WHERE application_id = :application_id AND id = :user_id"
            ),
            {"application_id": application_id, "user_id": user_id},
        )
        uow.session.execute(
            text(
                "DELETE FROM license "
                "WHERE application_id = :application_id AND id = :license_id"
            ),
            {"application_id": application_id, "license_id": license_id},
        )
        uow.commit()


def probe_application(uow_factory, application_id):
    code = f"web-reset-e2e-{uuid4().hex[:20]}"
    license_id = uuid4()
    license = factories.license_factory(
        license_id,
        application_id,
        code,
        is_credentials_license=True,
        limited_to_minutes=60,
    )
    with uow_factory() as uow:
        assert uow.applications.get(application_id) is not None
        uow.licenses.add(license)
        uow.commit()

    status, user_data = handlers.sign_up_with_license_code(
        commands.SignUpWithLicenseCode(
            application_id=application_id,
            code=code,
            ip_address="203.0.113.40",
            hardware_id="MACHINE-OLD",
            gpu_hardware_id="GPU-PRESERVED",
        ),
        uow_factory(),
    )
    assert status == "success"
    user_id, _ = user_data

    try:
        with uow_factory() as uow:
            application = uow.applications.get(application_id)
            user = uow.users.get(user_id, application_id)
            session = protection_model.login(
                application,
                user,
                300,
                "203.0.113.40",
                "website-hwid-reset-e2e",
                protection_model.AuthMethod.TOKEN_AUTH,
                "MACHINE-OLD",
                "GPU-PRESERVED",
                uow.sessions,
            )
            uow.sessions.add(session)
            uow.commit()

        response = run(
            reset_machine_hwid(
                HwidResetRequest(license_code=code),
                request(),
                uow_factory(),
                WebsiteHwidActor(fingerprint="e2e-test-actor"),
            )
        )
        assert response.application_id == application_id
        assert response.devices_reset == 1
        assert response.gpu_hwid_preserved is True

        repeated = run(
            reset_machine_hwid(
                HwidResetRequest(license_code=code),
                request(),
                uow_factory(),
                WebsiteHwidActor(fingerprint="e2e-test-actor"),
            )
        )
        assert repeated.already_pending is True

        with uow_factory() as uow:
            application = uow.applications.get(application_id)
            user = uow.users.get(user_id, application_id)
            device = user.registered_devices[0]
            assert device.hardware_id == "MACHINE-OLD"
            assert device.gpu_hardware_id == "GPU-PRESERVED"
            assert device.is_hardware_id_reset_pending is True
            assert uow.sessions.get_active_sessions_for_user(user_id) == []
            try:
                protection_model.login(
                    application,
                    user,
                    300,
                    "203.0.113.41",
                    "website-hwid-reset-e2e",
                    protection_model.AuthMethod.TOKEN_AUTH,
                    "MACHINE-NEW",
                    "GPU-WRONG",
                    uow.sessions,
                )
            except exceptions.GpuHardwareIdMismatch:
                pass
            else:
                raise AssertionError("Wrong GPU HWID was accepted")

        with uow_factory() as uow:
            application = uow.applications.get(application_id)
            user = uow.users.get(user_id, application_id)
            session = protection_model.login(
                application,
                user,
                300,
                "203.0.113.42",
                "website-hwid-reset-e2e",
                protection_model.AuthMethod.TOKEN_AUTH,
                "MACHINE-NEW",
                "GPU-PRESERVED",
                uow.sessions,
            )
            uow.sessions.add(session)
            uow.commit()

        with uow_factory() as uow:
            user = uow.users.get(user_id, application_id)
            device = user.registered_devices[0]
            assert device.hardware_id == "MACHINE-NEW"
            assert device.gpu_hardware_id == "GPU-PRESERVED"
            assert device.is_hardware_id_reset_pending is False
    finally:
        cleanup(uow_factory, application_id, license_id, user_id)


def main():
    engine = create_engine(
        os.environ.get("RAGEAUTH_E2E_DATABASE_URI", os.environ["DATABASE_URI"])
    )
    redis_client = redis.Redis.from_url(
        os.environ.get("RAGEAUTH_E2E_REDIS_URL", os.environ["REDIS_URL"])
    )
    orm.start_mappers()
    uow_factory = SqlAlchemyUnitOfWorkFactory(
        sessionmaker(engine, expire_on_commit=False),
        redis_client,
    )
    config.WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS = tuple(
        str(application_id) for application_id in APPLICATION_IDS
    )
    config.WEBSITE_HWID_RESET_COOLDOWN_SECONDS = 60

    for application_id in APPLICATION_IDS:
        probe_application(uow_factory, application_id)

    print("Website machine-HWID reset PostgreSQL/Redis E2E passed for both apps")


if __name__ == "__main__":
    main()
