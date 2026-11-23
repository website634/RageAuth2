"""Disposable PostgreSQL/Redis integration probe for the application license gate."""

import os
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import redis
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from authgate.adapters import orm
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection import commands, exceptions, factories, model
from authgate.entrypoints.fastapi.api.admin.license_management_endpoints import (
    _fetch_license,
)
from authgate.service_layer import handlers

COD_APPLICATION_ID = UUID("53dade4b-57de-412c-9cb7-4538d90085c5")


def create_license_user(
    application_id,
    *,
    code,
    minutes,
    active_until=None,
):
    license_obj = factories.license_factory(
        uuid4(),
        application_id,
        code,
        True,
        minutes,
    )
    user = factories.user_factory(
        uuid4(),
        application_id,
        factories.license_code_credentials_factory(license_obj),
    )
    model.activate_license(license_obj, user)
    if active_until is not None:
        user.membership.active_until = active_until
    return license_obj, user


def create_session(application_id, user_id, label):
    now = datetime.now(UTC)
    return model.Session(
        session_token=f"gate-e2e-{label}-{uuid4()}",
        application_id=application_id,
        user_id=user_id,
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        ip_address="203.0.113.10",
        user_agent="RageAuth gate E2E",
        auth_method=model.AuthMethod.TOKEN_AUTH,
        device_id=None,
    )


def main():
    database_uri = os.environ["RAGEAUTH_E2E_DATABASE_URI"]
    redis_url = os.environ["RAGEAUTH_E2E_REDIS_URL"]
    engine = create_engine(database_uri)
    redis_client = redis.Redis.from_url(redis_url)
    redis_client.flushdb()
    orm.start_mappers()
    uow_factory = SqlAlchemyUnitOfWorkFactory(
        sessionmaker(engine, expire_on_commit=False),
        redis_client,
    )

    now = datetime.now(UTC)
    other_application_id = uuid4()
    cod_application = factories.application_factory(
        COD_APPLICATION_ID,
        "COD gate E2E",
        [],
    )
    other_application = factories.application_factory(
        other_application_id,
        "Other app E2E",
        [],
    )
    active_license, active_user = create_license_user(
        COD_APPLICATION_ID,
        code=f"active-{uuid4()}",
        minutes=60,
        active_until=now + timedelta(minutes=60),
    )
    lifetime_license, lifetime_user = create_license_user(
        COD_APPLICATION_ID,
        code=f"lifetime-{uuid4()}",
        minutes=None,
    )
    expired_license, expired_user = create_license_user(
        COD_APPLICATION_ID,
        code=f"expired-{uuid4()}",
        minutes=60,
        active_until=now - timedelta(minutes=1),
    )
    individually_frozen_license, individually_frozen_user = create_license_user(
        COD_APPLICATION_ID,
        code=f"individual-{uuid4()}",
        minutes=60,
        active_until=now + timedelta(minutes=60),
    )
    unused_license = factories.license_factory(
        uuid4(),
        COD_APPLICATION_ID,
        f"unused-{uuid4()}",
        True,
        30,
    )
    other_license, other_user = create_license_user(
        other_application_id,
        code=f"other-{uuid4()}",
        minutes=60,
        active_until=now + timedelta(minutes=60),
    )

    with uow_factory() as uow:
        uow.applications.add(cod_application)
        uow.applications.add(other_application)
        for license_obj in (
            active_license,
            lifetime_license,
            expired_license,
            individually_frozen_license,
            unused_license,
            other_license,
        ):
            uow.licenses.add(license_obj)
        for user in (
            active_user,
            lifetime_user,
            expired_user,
            individually_frozen_user,
            other_user,
        ):
            uow.users.add(user)
        uow.commit()

    handlers.freeze_license(
        commands.FreezeLicense(
            application_id=COD_APPLICATION_ID,
            license_id=individually_frozen_license.id,
        ),
        uow_factory(),
    )

    cod_sessions = [
        create_session(COD_APPLICATION_ID, active_user.id, "active"),
        create_session(COD_APPLICATION_ID, expired_user.id, "expired"),
    ]
    other_session = create_session(
        other_application_id,
        other_user.id,
        "other",
    )
    with uow_factory() as uow:
        for session in (*cod_sessions, other_session):
            uow.sessions.add(session)
        uow.commit()

    freeze_result = handlers.freeze_application_license_gate(
        commands.FreezeApplicationLicenseGate(
            application_id=COD_APPLICATION_ID,
        ),
        uow_factory(),
    )
    assert freeze_result["changed"] is True
    assert freeze_result["active_licenses"] == 2
    assert freeze_result["unused_licenses"] == 1
    assert freeze_result["individually_frozen_licenses"] == 1
    assert freeze_result["sessions_revoked"] == len(cod_sessions)
    for session in cod_sessions:
        assert redis_client.get(f"session:{session.session_token}") is None
    assert redis_client.get(f"session:{other_session.session_token}") is not None

    frozen_active_info = _fetch_license(
        uow_factory(),
        COD_APPLICATION_ID,
        license_id=active_license.id,
    )
    frozen_unused_info = _fetch_license(
        uow_factory(),
        COD_APPLICATION_ID,
        license_id=unused_license.id,
    )
    other_info = _fetch_license(
        uow_factory(),
        other_application_id,
        license_id=other_license.id,
    )
    assert frozen_active_info["status"] == "frozen"
    assert frozen_active_info["application_gate_is_frozen"] is True
    assert 59 * 60 <= frozen_active_info["remaining_seconds"] <= 60 * 60
    assert frozen_unused_info["status"] == "frozen"
    assert frozen_unused_info["is_frozen"] is True
    assert frozen_unused_info["remaining_seconds"] == 30 * 60
    assert other_info["status"] == "active"
    assert other_info["application_gate_is_frozen"] is False

    rogue_session = create_session(
        COD_APPLICATION_ID,
        active_user.id,
        "post-freeze",
    )
    with uow_factory() as uow:
        uow.sessions.add(rogue_session)
        uow.commit()

    repeated_freeze = handlers.freeze_application_license_gate(
        commands.FreezeApplicationLicenseGate(
            application_id=COD_APPLICATION_ID,
        ),
        uow_factory(),
    )
    assert repeated_freeze["changed"] is False
    assert repeated_freeze["revision"] == freeze_result["revision"]
    assert repeated_freeze["frozen_at"] == freeze_result["frozen_at"]
    assert repeated_freeze["sessions_revoked"] == 1
    assert redis_client.get(f"session:{rogue_session.session_token}") is None

    try:
        handlers.update_license(
            commands.UpdateLicense(
                id=unused_license.id,
                application_id=COD_APPLICATION_ID,
                code=unused_license.code,
                is_credentials_license=True,
                limited_to_minutes=unused_license.limited_to_minutes + 1,
            ),
            uow_factory(),
        )
    except exceptions.LicenseGateMutationNotAllowed:
        pass
    else:
        raise AssertionError("An unused key duration changed during the freeze")

    try:
        handlers.delete_license(
            commands.DeleteLicense(
                id=active_license.id,
                application_id=COD_APPLICATION_ID,
                revoke_granted_time=False,
            ),
            uow_factory(),
        )
    except exceptions.LicenseGateMutationNotAllowed:
        pass
    else:
        raise AssertionError("A key was deleted while the gate was frozen")

    try:
        handlers.sign_up_with_license_code(
            commands.SignUpWithLicenseCode(
                application_id=COD_APPLICATION_ID,
                code=unused_license.code,
                ip_address="203.0.113.11",
                hardware_id="machine-e2e",
                gpu_hardware_id="gpu-e2e",
            ),
            uow_factory(),
        )
    except exceptions.FrozenMembership:
        pass
    else:
        raise AssertionError("An unused key activated while the gate was frozen")

    operation_id = uuid4()
    add_result = handlers.add_time_to_frozen_application_licenses(
        commands.AddTimeToFrozenApplicationLicenses(
            application_id=COD_APPLICATION_ID,
            operation_id=operation_id,
            minutes=120,
            reason="E2E compensation",
        ),
        uow_factory(),
    )
    assert add_result["finite_memberships_extended"] == 1
    assert add_result["lifetime_memberships_skipped"] == 1
    assert add_result["unused_licenses_adjusted"] == 0
    assert add_result["idempotent_replay"] is False

    replay_result = handlers.add_time_to_frozen_application_licenses(
        commands.AddTimeToFrozenApplicationLicenses(
            application_id=COD_APPLICATION_ID,
            operation_id=operation_id,
            minutes=120,
            reason="E2E compensation",
        ),
        uow_factory(),
    )
    assert replay_result["idempotent_replay"] is True
    assert replay_result["finite_memberships_extended"] == 1

    try:
        handlers.add_time_to_frozen_application_licenses(
            commands.AddTimeToFrozenApplicationLicenses(
                application_id=COD_APPLICATION_ID,
                operation_id=operation_id,
                minutes=121,
                reason="E2E compensation",
            ),
            uow_factory(),
        )
    except exceptions.LicenseGateOperationConflict:
        pass
    else:
        raise AssertionError("An idempotency operation accepted different data")

    try:
        handlers.admin_api_adjust_user_membership_time(
            commands.AdminApiAdjustUserMembershipTime(
                application_id=COD_APPLICATION_ID,
                user_id=expired_user.id,
                adjustment_delta_minutes=60,
            ),
            uow_factory(),
        )
    except exceptions.LicenseGateAdjustmentNotAllowed:
        pass
    else:
        raise AssertionError("A key inactive at freeze received extra time")

    with engine.begin() as connection:
        connection.execute(
            text("""
                UPDATE application
                SET license_gate_frozen_at =
                    license_gate_frozen_at - interval '2 hours'
                WHERE id = :application_id
                """),
            {"application_id": COD_APPLICATION_ID},
        )
        connection.execute(
            text("""
                UPDATE membership
                SET active_until = active_until - interval '2 hours'
                WHERE application_id = :application_id
                  AND id = :membership_id
                """),
            {
                "application_id": COD_APPLICATION_ID,
                "membership_id": active_user.membership.id,
            },
        )

    unused_minutes_before = unused_license.limited_to_minutes
    unfreeze_result = handlers.unfreeze_application_license_gate(
        commands.UnfreezeApplicationLicenseGate(
            application_id=COD_APPLICATION_ID,
        ),
        uow_factory(),
    )
    assert unfreeze_result["changed"] is True
    assert unfreeze_result["frozen_duration_seconds"] >= 2 * 60 * 60
    assert unfreeze_result["finite_memberships_extended"] == 1
    assert unfreeze_result["lifetime_memberships_skipped"] == 1
    assert unfreeze_result["unused_licenses_adjusted"] == 0

    with engine.connect() as connection:
        state = (
            connection.execute(
                text("""
                    SELECT
                        app.license_gate_frozen_at,
                        active_membership.active_until,
                        active_membership.session_invalid_before,
                        lifetime_membership.is_lifetime,
                        individual_membership.frozen_at AS individual_frozen_at,
                        unused.limited_to_minutes AS unused_minutes,
                        other_membership.active_until AS other_active_until
                    FROM application app
                    JOIN membership active_membership
                      ON active_membership.application_id = app.id
                     AND active_membership.id = :active_membership_id
                    JOIN membership lifetime_membership
                      ON lifetime_membership.application_id = app.id
                     AND lifetime_membership.id = :lifetime_membership_id
                    JOIN membership individual_membership
                      ON individual_membership.application_id = app.id
                     AND individual_membership.id = :individual_membership_id
                    JOIN license unused
                      ON unused.application_id = app.id
                     AND unused.id = :unused_license_id
                    JOIN membership other_membership
                      ON other_membership.application_id = :other_application_id
                     AND other_membership.id = :other_membership_id
                    WHERE app.id = :application_id
                    """),
                {
                    "application_id": COD_APPLICATION_ID,
                    "active_membership_id": active_user.membership.id,
                    "lifetime_membership_id": lifetime_user.membership.id,
                    "individual_membership_id": individually_frozen_user.membership.id,
                    "unused_license_id": unused_license.id,
                    "other_application_id": other_application_id,
                    "other_membership_id": other_user.membership.id,
                },
            )
            .mappings()
            .one()
        )
    assert state["license_gate_frozen_at"] is None
    remaining = (state["active_until"] - datetime.now(UTC)).total_seconds()
    assert 179 * 60 <= remaining <= 181 * 60
    assert state["session_invalid_before"] is not None
    assert state["is_lifetime"] is True
    assert state["individual_frozen_at"] is not None
    assert state["unused_minutes"] == unused_minutes_before
    assert (
        58 * 60
        <= (state["other_active_until"] - datetime.now(UTC)).total_seconds()
        <= 61 * 60
    )

    repeated_unfreeze = handlers.unfreeze_application_license_gate(
        commands.UnfreezeApplicationLicenseGate(
            application_id=COD_APPLICATION_ID,
        ),
        uow_factory(),
    )
    assert repeated_unfreeze["changed"] is False

    print("application license gate PostgreSQL/Redis E2E passed")


if __name__ == "__main__":
    main()
