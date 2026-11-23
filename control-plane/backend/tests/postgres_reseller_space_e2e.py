"""Disposable PostgreSQL/Redis integration probe for token-only reseller spaces."""

import asyncio
import os
from uuid import uuid4

import redis
from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from authgate.adapters import orm
from authgate.adapters.password_hasher import PasslibHasher
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection import factories
from authgate.entrypoints.fastapi.api.admin.reseller_endpoints import (
    ResellerSpaceCreate,
    RotateResellerTokenRequest,
    create_reseller_space,
    disable_reseller_space,
    revoke_reseller_token,
    rotate_reseller_token,
)
from authgate.entrypoints.fastapi.api.reseller import access_tokens
from authgate.entrypoints.fastapi.api.reseller.endpoints import (
    GenerateLicensesRequest,
    ResellerLoginRequest,
    generate_licenses,
    get_license,
    get_reseller_claims,
    login,
)


def run(awaitable):
    return asyncio.run(awaitable)


def expect_status(status_code, awaitable):
    try:
        run(awaitable)
    except HTTPException as error:
        assert error.status_code == status_code
    else:
        raise AssertionError(f"Expected HTTP {status_code}")


def main():
    engine = create_engine(os.environ["RAGEAUTH_E2E_DATABASE_URI"])
    redis_client = redis.Redis.from_url(os.environ["RAGEAUTH_E2E_REDIS_URL"])
    redis_client.flushdb()
    orm.start_mappers()
    uow_factory = SqlAlchemyUnitOfWorkFactory(
        sessionmaker(engine, expire_on_commit=False),
        redis_client,
    )
    password_hasher = PasslibHasher()

    application_id = uuid4()
    application = factories.application_factory(application_id, "Reseller E2E", [])
    with uow_factory() as uow:
        uow.applications.add(application)
        uow.commit()

    created = run(
        create_reseller_space(
            uow_factory(),
            password_hasher,
            application,
            ResellerSpaceCreate(name="Unlimited Partner"),
        )
    )
    assert created.access_token.startswith("rgr_")
    assert created.unlimited_access is True
    assert created.max_keys_total is None
    assert set(created.scopes) == access_tokens.ALL_RESELLER_SCOPES

    claims = run(get_reseller_claims(uow_factory(), created.access_token))
    assert claims.application_id == application_id
    assert claims.reseller_id == created.id
    assert claims.auth_mode == "access_token"

    with engine.connect() as connection:
        stored = (
            connection.execute(
                text("""
                    SELECT
                        r.username,
                        r.is_token_only,
                        r.unlimited_access,
                        rat.token_hash,
                        rat.token_prefix
                    FROM reseller r
                    JOIN reseller_access_token rat
                      ON rat.application_id = r.application_id
                     AND rat.reseller_id = r.id
                    WHERE r.application_id = :application_id
                      AND r.id = :reseller_id
                      AND rat.revoked_at IS NULL
                    """),
                {
                    "application_id": application_id,
                    "reseller_id": created.id,
                },
            )
            .mappings()
            .one()
        )
    assert stored["is_token_only"] is True
    assert stored["unlimited_access"] is True
    assert stored["token_hash"] == access_tokens.hash_access_token(created.access_token)
    assert stored["token_prefix"] == created.access_token[:12]
    assert created.access_token != stored["token_hash"]

    expect_status(
        401,
        login(
            uow_factory(),
            password_hasher,
            ResellerLoginRequest(
                application_id=application_id,
                username=stored["username"],
                password="not-a-real-password",
            ),
        ),
    )

    generated = run(
        generate_licenses(
            uow_factory(),
            claims,
            GenerateLicensesRequest(
                duration_minutes=1440,
                count=25,
                code_prefix="rage-",
                code_pattern="xxxx-xxxx-xxxx-xxxx",
                code_character_set="lower_alnum",
                note="reseller e2e",
            ),
        )
    )
    assert generated["count"] == 25
    assert generated["cost_cents"] == 0
    assert len(set(generated["codes"])) == 25

    with engine.connect() as connection:
        generated_rows = (
            connection.execute(
                text("""
                    SELECT id, code, limited_to_minutes, reseller_id, note
                    FROM license
                    WHERE application_id = :application_id
                      AND reseller_id = :reseller_id
                    ORDER BY created_at
                    """),
                {
                    "application_id": application_id,
                    "reseller_id": created.id,
                },
            )
            .mappings()
            .all()
        )
    assert len(generated_rows) == 25
    assert all(row["limited_to_minutes"] == 1440 for row in generated_rows)
    assert all(row["note"] == "reseller e2e" for row in generated_rows)

    other = run(
        create_reseller_space(
            uow_factory(),
            password_hasher,
            application,
            ResellerSpaceCreate(name="Other Partner"),
        )
    )
    other_claims = run(get_reseller_claims(uow_factory(), other.access_token))
    other_generated = run(
        generate_licenses(
            uow_factory(),
            other_claims,
            GenerateLicensesRequest(lifetime=True, count=1),
        )
    )
    with engine.connect() as connection:
        other_license_id = connection.execute(
            text("""
                SELECT id
                FROM license
                WHERE application_id = :application_id
                  AND code = :code
                """),
            {
                "application_id": application_id,
                "code": other_generated["codes"][0],
            },
        ).scalar_one()
    expect_status(404, get_license(uow_factory(), claims, other_license_id))

    rotated = run(
        rotate_reseller_token(
            uow_factory(),
            application,
            created.id,
            RotateResellerTokenRequest(scopes=[access_tokens.LICENSES_READ]),
        )
    )
    expect_status(401, get_reseller_claims(uow_factory(), created.access_token))
    limited_claims = run(get_reseller_claims(uow_factory(), rotated.access_token))
    expect_status(
        403,
        generate_licenses(
            uow_factory(),
            limited_claims,
            GenerateLicensesRequest(lifetime=True, count=1),
        ),
    )

    run(revoke_reseller_token(uow_factory(), application, created.id))
    expect_status(401, get_reseller_claims(uow_factory(), rotated.access_token))

    replacement = run(
        rotate_reseller_token(
            uow_factory(),
            application,
            created.id,
            RotateResellerTokenRequest(),
        )
    )
    run(disable_reseller_space(uow_factory(), application, created.id))
    expect_status(401, get_reseller_claims(uow_factory(), replacement.access_token))

    with engine.connect() as connection:
        audit_count = connection.execute(
            text("""
                SELECT count(*)
                FROM audit_log
                WHERE application_id = :application_id
                  AND actor_type IN ('admin_api', 'reseller_access_token')
                """),
            {"application_id": application_id},
        ).scalar_one()
    assert audit_count >= 7
    print("token-only reseller space PostgreSQL/Redis E2E passed")


if __name__ == "__main__":
    main()
