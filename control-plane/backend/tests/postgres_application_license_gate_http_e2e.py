"""HTTP probe for the COD-only Admin API license gate routes."""

import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

from sqlalchemy import create_engine, text

COD_APPLICATION_ID = UUID("53dade4b-57de-412c-9cb7-4538d90085c5")


def request_json(base_url, method, path, *, token=None, body=None):
    serialized = (
        json.dumps(body, separators=(",", ":")).encode("utf-8")
        if body is not None
        else None
    )
    headers = {"accept": "application/json"}
    if token:
        headers["authorization"] = f"Bearer {token}"
    if serialized is not None:
        headers["content-type"] = "application/json"
    request = Request(
        f"{base_url}{path}",
        data=serialized,
        headers=headers,
        method=method,
    )
    try:
        with urlopen(request, timeout=10) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except HTTPError as error:
        raw = error.read()
        return error.code, json.loads(raw) if raw else None


def main():
    database_uri = os.environ["RAGEAUTH_E2E_DATABASE_URI"]
    base_url = os.environ["RAGEAUTH_E2E_HTTP_BASE_URL"].rstrip("/")
    engine = create_engine(database_uri)
    with engine.connect() as connection:
        applications = connection.execute(text("""
                SELECT id, admin_api_key
                FROM application
                ORDER BY id
                """)).mappings()
        keys = {row["id"]: row["admin_api_key"] for row in applications}
        unused_minutes_before = connection.execute(
            text("""
                SELECT limited_to_minutes
                FROM license
                WHERE application_id = :application_id
                  AND activated = false
                  AND is_deleted = false
                LIMIT 1
                """),
            {"application_id": COD_APPLICATION_ID},
        ).scalar_one()

    cod_admin_key = keys[COD_APPLICATION_ID]
    other_application_id = next(
        application_id
        for application_id in keys
        if application_id != COD_APPLICATION_ID
    )
    other_admin_key = keys[other_application_id]
    path = "/admin/licenses/gate"

    status, _ = request_json(base_url, "GET", path)
    assert status in (401, 403)

    status, _ = request_json(
        base_url,
        "GET",
        path,
        token=other_admin_key,
    )
    assert status == 404

    status, initial = request_json(
        base_url,
        "GET",
        path,
        token=cod_admin_key,
    )
    assert status == 200
    assert initial["application_id"] == str(COD_APPLICATION_ID)
    assert initial["frozen"] is False

    status, not_frozen = request_json(
        base_url,
        "POST",
        f"{path}/add-time",
        token=cod_admin_key,
        body={
            "operation_id": str(uuid4()),
            "minutes": 60,
            "reason": "must fail while online",
        },
    )
    assert status == 409
    assert "not frozen" in not_frozen["detail"].lower()

    status, frozen = request_json(
        base_url,
        "POST",
        f"{path}/freeze",
        token=cod_admin_key,
    )
    assert status == 200
    assert frozen["frozen"] is True
    assert frozen["changed"] is True
    assert frozen["unused_licenses_frozen"] == frozen["unused_licenses"]

    status, repeated = request_json(
        base_url,
        "POST",
        f"{path}/freeze",
        token=cod_admin_key,
    )
    assert status == 200
    assert repeated["changed"] is False
    assert repeated["revision"] == frozen["revision"]
    assert repeated["frozen_at"] == frozen["frozen_at"]

    operation_id = uuid4()
    request_body = {
        "operation_id": str(operation_id),
        "minutes": 30,
        "reason": "HTTP E2E compensation",
    }
    status, adjustment = request_json(
        base_url,
        "POST",
        f"{path}/add-time",
        token=cod_admin_key,
        body=request_body,
    )
    assert status == 200
    assert adjustment["finite_memberships_extended"] == 1
    assert adjustment["lifetime_memberships_skipped"] == 1
    assert adjustment["unused_licenses_adjusted"] == 0
    assert adjustment["idempotent_replay"] is False

    status, replay = request_json(
        base_url,
        "POST",
        f"{path}/add-time",
        token=cod_admin_key,
        body=request_body,
    )
    assert status == 200
    assert replay["idempotent_replay"] is True

    status, unfrozen = request_json(
        base_url,
        "POST",
        f"{path}/unfreeze",
        token=cod_admin_key,
    )
    assert status == 200
    assert unfrozen["frozen"] is False
    assert unfrozen["changed"] is True
    assert unfrozen["unused_licenses_adjusted"] == 0

    with engine.connect() as connection:
        unused_minutes_after = connection.execute(
            text("""
                SELECT limited_to_minutes
                FROM license
                WHERE application_id = :application_id
                  AND activated = false
                  AND is_deleted = false
                LIMIT 1
                """),
            {"application_id": COD_APPLICATION_ID},
        ).scalar_one()
    assert unused_minutes_after == unused_minutes_before

    print("application license gate HTTP E2E passed")


if __name__ == "__main__":
    main()
