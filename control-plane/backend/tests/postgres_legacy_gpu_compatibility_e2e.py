"""Disposable PostgreSQL/public-gateway probe for legacy GPU compatibility."""

import json
import os
from urllib import error, request
from uuid import UUID, uuid4

import redis
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from authgate.adapters import orm
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection import commands, exceptions, factories
from authgate.domain.protection import model as protection_model
from authgate.service_layer import handlers

APPLICATIONS = {
    UUID("715ee98d-a971-49e7-a933-8a43bfe8ee43"): (
        "https://api.ragebyte.xyz/loader-gateway"
    ),
    UUID("53dade4b-57de-412c-9cb7-4538d90085c5"): (
        "https://api.ragebyte.xyz/cod-loader-gateway"
    ),
}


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

    with uow_factory() as uow:
        assert uow.users.get(user_id, application_id) is None
        assert uow.licenses.get(license_id, application_id) is None


def gateway_login(gateway_url, code, hardware_id, gpu_hardware_id):
    payload = json.dumps(
        {
            "license": code,
            "hardware_id": hardware_id,
            "gpu_hardware_id": gpu_hardware_id,
            "loader_version": "1.0.0",
        }
    ).encode()
    login_request = request.Request(
        f"{gateway_url}/auth/login",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "RageAuth-GPU-Upgrade-E2E/1.0",
        },
        method="POST",
    )
    with request.urlopen(login_request, timeout=20) as response:
        body = json.loads(response.read())
        assert response.status == 200
        assert body["success"] is True


def gateway_login_failure(
    gateway_url, code, hardware_id, gpu_hardware_id, expected_code
):
    payload = json.dumps(
        {
            "license": code,
            "hardware_id": hardware_id,
            "gpu_hardware_id": gpu_hardware_id,
            "loader_version": "1.0.0",
        }
    ).encode()
    login_request = request.Request(
        f"{gateway_url}/auth/login",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "RageAuth-GPU-Upgrade-E2E/1.0",
        },
        method="POST",
    )
    try:
        request.urlopen(login_request, timeout=20)
    except error.HTTPError as exception:
        body = json.loads(exception.read())
        assert body["code"] == expected_code
    else:
        raise AssertionError(
            f"Gateway accepted a request expected to fail: {expected_code}"
        )


def probe_application(uow_factory, application_id, gateway_url):
    unique = uuid4().hex
    code = f"legacy-gpu-e2e-{unique[:20]}"
    license_id = uuid4()
    machine_hwid = f"hw_e2e_{unique}"
    legacy_gpu_hwid = "gpu_" + "a" * 64
    other_legacy_gpu_hwid = "gpu_" + "b" * 64
    third_legacy_gpu_hwid = "gpu_" + "c" * 64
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
            ip_address="203.0.113.70",
            hardware_id=machine_hwid,
            gpu_hardware_id=legacy_gpu_hwid,
        ),
        uow_factory(),
    )
    assert status == "success"
    user_id, _ = user_data

    try:
        gateway_login(gateway_url, code, machine_hwid, other_legacy_gpu_hwid)
        gateway_login(gateway_url, code, machine_hwid, third_legacy_gpu_hwid)
        gateway_login_failure(
            gateway_url,
            code,
            "hw_" + "d" * 64,
            legacy_gpu_hwid,
            "hwid_mismatch",
        )
        gateway_login_failure(
            gateway_url,
            f"missing-{unique[:20]}",
            "hw_" + "e" * 64,
            "gpu_" + "f" * 64,
            "license_not_found",
        )

        with uow_factory() as uow:
            application = uow.applications.get(application_id)
            user = uow.users.get(user_id, application_id)
            device = user.registered_devices[0]
            assert device.gpu_hardware_id == legacy_gpu_hwid
            for rejected_gpu in ("gpu_invalid", "gpu2_" + "d" * 64):
                try:
                    protection_model.login(
                        application,
                        user,
                        300,
                        "203.0.113.71",
                        "legacy-gpu-compatibility-e2e",
                        protection_model.AuthMethod.TOKEN_AUTH,
                        machine_hwid,
                        rejected_gpu,
                        uow.sessions,
                    )
                except exceptions.GpuHardwareIdMismatch:
                    pass
                else:
                    raise AssertionError("A non-legacy GPU variance was accepted")

            device.mark_hardware_id_reset_pending()
            try:
                protection_model.login(
                    application,
                    user,
                    300,
                    "203.0.113.72",
                    "legacy-gpu-compatibility-e2e",
                    protection_model.AuthMethod.TOKEN_AUTH,
                    f"hw_e2e_new_{unique}",
                    other_legacy_gpu_hwid,
                    uow.sessions,
                )
            except exceptions.GpuHardwareIdMismatch:
                pass
            else:
                raise AssertionError(
                    "Legacy GPU variance bypassed a pending machine-HWID reset"
                )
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
    for application_id, gateway_url in APPLICATIONS.items():
        probe_application(uow_factory, application_id, gateway_url)
    print("Legacy GPU compatibility E2E passed for both public gateways")


if __name__ == "__main__":
    main()
