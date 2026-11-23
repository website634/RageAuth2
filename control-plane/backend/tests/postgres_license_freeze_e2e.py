"""Disposable PostgreSQL/Redis integration probe for license freezing.

Run this only against throwaway services. The database is expected to be empty
and migrated to the current Alembic head before this script starts.
"""

import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import redis
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from authgate import views
from authgate.adapters import orm
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection import commands, exceptions, factories, model
from authgate.service_layer import handlers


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

    application_id = uuid4()
    license_id = uuid4()
    unused_license_id = uuid4()
    expired_license_id = uuid4()
    user_id = uuid4()
    expired_user_id = uuid4()
    license_code = f"freeze-e2e-{uuid4()}"
    unused_license_code = f"freeze-unused-e2e-{uuid4()}"
    expired_license_code = f"freeze-expired-e2e-{uuid4()}"
    application = factories.application_factory(application_id, "Freeze E2E", [])
    license_obj = factories.license_factory(
        license_id,
        application_id,
        license_code,
        True,
        60,
    )
    user = factories.user_factory(
        user_id,
        application_id,
        factories.license_code_credentials_factory(license_obj),
    )
    model.activate_license(license_obj, user)
    unused_license = factories.license_factory(
        unused_license_id,
        application_id,
        unused_license_code,
        True,
        60,
    )
    expired_license = factories.license_factory(
        expired_license_id,
        application_id,
        expired_license_code,
        True,
        60,
    )
    expired_user = factories.user_factory(
        expired_user_id,
        application_id,
        factories.license_code_credentials_factory(expired_license),
    )
    model.activate_license(expired_license, expired_user)
    expired_user.membership.active_until = datetime.now(UTC) - timedelta(hours=1)

    with uow_factory() as uow:
        uow.applications.add(application)
        uow.licenses.add(license_obj)
        uow.licenses.add(unused_license)
        uow.licenses.add(expired_license)
        uow.users.add(user)
        uow.users.add(expired_user)
        uow.commit()

    handlers.freeze_license(
        commands.FreezeLicense(
            application_id=application_id,
            license_id=unused_license_id,
        ),
        uow_factory(),
    )
    frozen_unused = views.admin.get_license_by_code(
        application_id,
        unused_license_code,
        uow_factory(),
    )
    assert frozen_unused["is_frozen"] is True
    assert frozen_unused["frozen_at"] is not None
    try:
        handlers.sign_up_with_license_code(
            commands.SignUpWithLicenseCode(
                application_id=application_id,
                code=unused_license_code,
                ip_address="203.0.113.12",
                hardware_id="freeze-unused-hwid",
                gpu_hardware_id="freeze-unused-gpu",
            ),
            uow_factory(),
        )
    except exceptions.FrozenMembership:
        pass
    else:
        raise AssertionError("A frozen unused license was activated")

    handlers.freeze_license(
        commands.FreezeLicense(
            application_id=application_id,
            license_id=expired_license_id,
        ),
        uow_factory(),
    )
    frozen_expired = views.admin.get_license_by_code(
        application_id,
        expired_license_code,
        uow_factory(),
    )
    assert frozen_expired["is_frozen"] is True
    assert frozen_expired["remaining_seconds"] == 0

    handlers.admin_api_adjust_user_membership_time(
        commands.AdminApiAdjustUserMembershipTime(
            application_id=application_id,
            user_id=expired_user_id,
            adjustment_delta_minutes=90,
        ),
        uow_factory(),
    )
    adjusted_expired = views.admin.get_license_by_code(
        application_id,
        expired_license_code,
        uow_factory(),
    )
    assert adjusted_expired["is_frozen"] is True
    assert 5395 <= adjusted_expired["remaining_seconds"] <= 5400

    handlers.unfreeze_license(
        commands.UnfreezeLicense(
            application_id=application_id,
            license_id=unused_license_id,
        ),
        uow_factory(),
    )
    unfrozen_unused = views.admin.get_license_by_code(
        application_id,
        unused_license_code,
        uow_factory(),
    )
    assert unfrozen_unused["is_frozen"] is False
    assert unfrozen_unused["activated_by_user_id"] is None

    now = datetime.now(UTC)
    old_session = model.Session(
        session_token=f"freeze-e2e-{uuid4()}",
        application_id=application_id,
        user_id=user_id,
        issued_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(hours=1),
        ip_address="203.0.113.10",
        user_agent="RageAuth freeze E2E",
        auth_method=model.AuthMethod.TOKEN_AUTH,
        device_id=None,
    )
    with uow_factory() as uow:
        uow.sessions.add(old_session)
        uow.commit()

    handlers.freeze_license(
        commands.FreezeLicense(
            application_id=application_id,
            license_id=license_id,
        ),
        uow_factory(),
    )
    frozen = views.admin.get_license_by_code(
        application_id,
        license_code,
        uow_factory(),
    )
    assert frozen["is_frozen"] is True
    assert 3595 <= frozen["remaining_seconds"] <= 3600
    assert redis_client.get(f"session:{old_session.session_token}") is None

    with engine.begin() as connection:
        connection.execute(
            text("""
                UPDATE membership
                SET frozen_at = frozen_at - interval '2 hours',
                    active_until = active_until - interval '2 hours'
                WHERE application_id = :application_id
                  AND user_id = :user_id
                """),
            {"application_id": application_id, "user_id": user_id},
        )

    unfreeze_started_at = datetime.now(UTC)
    handlers.unfreeze_license(
        commands.UnfreezeLicense(
            application_id=application_id,
            license_id=license_id,
        ),
        uow_factory(),
    )
    unfrozen = views.admin.get_license_by_code(
        application_id,
        license_code,
        uow_factory(),
    )
    assert unfrozen["is_frozen"] is False
    assert 3595 <= unfrozen["remaining_seconds"] <= 3600

    with engine.connect() as connection:
        session_invalid_before = connection.execute(
            text("""
                SELECT session_invalid_before
                FROM membership
                WHERE application_id = :application_id
                  AND user_id = :user_id
                """),
            {"application_id": application_id, "user_id": user_id},
        ).scalar_one()
    assert session_invalid_before >= unfreeze_started_at

    in_flight_session = model.Session(
        session_token=f"freeze-race-e2e-{uuid4()}",
        application_id=application_id,
        user_id=user_id,
        issued_at=unfreeze_started_at,
        expires_at=unfreeze_started_at + timedelta(hours=1),
        ip_address="203.0.113.11",
        user_agent="RageAuth freeze race E2E",
        auth_method=model.AuthMethod.TOKEN_AUTH,
        device_id=None,
    )

    # Simulate pre-freeze and in-flight tokens being restored after unfreeze.
    with uow_factory() as uow:
        uow.sessions.add(old_session)
        uow.sessions.add(in_flight_session)
        uow.commit()
    assert views.admin.get_active_users(application_id, uow_factory()) == []
    for stale_session in (old_session, in_flight_session):
        try:
            handlers.authenticate_user(
                commands.AuthenticateUser(
                    authenticated_application=application,
                    session_token=stale_session.session_token,
                    ip_address=stale_session.ip_address,
                ),
                uow_factory(),
            )
        except exceptions.InvalidSessionToken:
            pass
        else:
            raise AssertionError("A stale freeze session was accepted after unfreeze")
        assert redis_client.get(f"session:{stale_session.session_token}") is None

    try:
        with engine.begin() as connection:
            connection.execute(
                text("""
                    UPDATE membership
                    SET frozen_at = now(), frozen_by_license_id = NULL
                    WHERE application_id = :application_id
                      AND user_id = :user_id
                    """),
                {"application_id": application_id, "user_id": user_id},
            )
    except IntegrityError:
        pass
    else:
        raise AssertionError("The database accepted an incomplete freeze state")

    print("license freeze PostgreSQL/Redis E2E passed")


if __name__ == "__main__":
    main()
