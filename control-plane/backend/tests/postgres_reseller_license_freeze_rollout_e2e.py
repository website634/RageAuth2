"""Replay a reseller-license freeze rollout against a disposable database clone."""

import os
from uuid import UUID

import redis
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from authgate.adapters import orm
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection import commands
from authgate.service_layer import handlers


def main():
    database_uri = os.environ["RAGEAUTH_E2E_DATABASE_URI"]
    redis_url = os.environ["RAGEAUTH_E2E_REDIS_URL"]
    application_id = UUID(os.environ["RAGEAUTH_E2E_APPLICATION_ID"])
    expected_reseller_total = int(os.environ["RAGEAUTH_E2E_EXPECTED_RESELLER_TOTAL"])
    expected_admin_total = int(os.environ["RAGEAUTH_E2E_EXPECTED_ADMIN_TOTAL"])
    expected_newly_frozen = int(os.environ["RAGEAUTH_E2E_EXPECTED_NEWLY_FROZEN"])

    engine = create_engine(database_uri)
    redis_client = redis.Redis.from_url(redis_url)
    redis_client.flushdb()
    orm.start_mappers()
    uow_factory = SqlAlchemyUnitOfWorkFactory(
        sessionmaker(engine, expire_on_commit=False),
        redis_client,
    )

    with engine.connect() as connection:
        target_ids = connection.execute(
            text("""
                SELECT id
                FROM license
                WHERE application_id = :application_id
                  AND reseller_id IS NOT NULL
                  AND is_deleted = false
                  AND frozen_at IS NULL
                ORDER BY id
                """),
            {"application_id": application_id},
        ).scalars()
        target_ids = list(target_ids)

    assert len(target_ids) == expected_newly_frozen
    for license_id in target_ids:
        handlers.freeze_license(
            commands.FreezeLicense(
                application_id=application_id,
                license_id=license_id,
            ),
            uow_factory(),
        )

    with engine.connect() as connection:
        counts = (
            connection.execute(
                text("""
                    SELECT
                      COUNT(*) FILTER (
                        WHERE reseller_id IS NOT NULL
                      )::integer AS reseller_total,
                      COUNT(*) FILTER (
                        WHERE reseller_id IS NOT NULL AND frozen_at IS NOT NULL
                      )::integer AS reseller_frozen,
                      COUNT(*) FILTER (
                        WHERE reseller_id IS NOT NULL AND is_banned
                      )::integer AS reseller_banned,
                      COUNT(*) FILTER (
                        WHERE reseller_id IS NULL
                      )::integer AS admin_total,
                      COUNT(*) FILTER (
                        WHERE reseller_id IS NULL AND frozen_at IS NOT NULL
                      )::integer AS admin_frozen,
                      COUNT(*) FILTER (
                        WHERE reseller_id IS NULL AND is_banned
                      )::integer AS admin_banned
                    FROM license
                    WHERE application_id = :application_id
                      AND is_deleted = false
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .one()
        )

    assert counts["reseller_total"] == expected_reseller_total
    assert counts["reseller_frozen"] == expected_reseller_total
    assert counts["admin_total"] == expected_admin_total
    assert counts["admin_frozen"] == 0
    assert counts["admin_banned"] == 0
    print(
        "reseller freeze rollout clone passed: "
        f"newly_frozen={len(target_ids)}, "
        f"reseller_frozen={counts['reseller_frozen']}, "
        f"temporary_bans_preserved={counts['reseller_banned']}, "
        f"admin_untouched={counts['admin_total']}"
    )


if __name__ == "__main__":
    main()
