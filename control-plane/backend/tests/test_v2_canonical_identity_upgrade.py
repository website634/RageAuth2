from types import SimpleNamespace
from uuid import UUID

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from authgate.entrypoints.fastapi.api.integration import endpoints


APPLICATION_ID = UUID("11111111-2222-4333-8444-555555555555")
USER_ID = UUID("66666666-7777-4888-9999-aaaaaaaaaaaa")
DEVICE_ID = UUID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
PREVIOUS_HWID = "hw2_" + "1" * 64
CANONICAL_HWID = "hw2_" + "2" * 64
GPU_ID = "gpu2_" + "3" * 64


class FakeResult:
    def __init__(self, row=None, first=None):
        self.row = row
        self.first_value = first

    def mappings(self):
        return self

    def one_or_none(self):
        return self.row

    def first(self):
        return self.first_value


class FakeSession:
    def __init__(self, row, collision=False):
        self.row = row
        self.collision = collision
        self.statements = []

    def execute(self, statement, parameters=None):
        sql = str(statement)
        self.statements.append((sql, parameters or {}))
        if "SELECT id, hardware_id, gpu_hardware_id" in sql:
            return FakeResult(row=self.row)
        if "SELECT 1" in sql and "FROM device" in sql:
            return FakeResult(first=(1,) if self.collision else None)
        return FakeResult()


class FakeUow:
    def __init__(self, row, collision=False):
        self.session = FakeSession(row, collision)
        self.commit_count = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def commit(self):
        self.commit_count += 1


def make_request():
    value = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/integration/auth/upgrade_v2_device_identity",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 45678),
            "scheme": "https",
            "server": ("rageauth-core", 443),
        }
    )
    value.state.request_id = "canonical-migration-test"
    return value


def migration_request(gpu_hardware_id=GPU_ID):
    return endpoints.UpgradeV2DeviceIdentityRequest(
        previous_hardware_id=PREVIOUS_HWID,
        hardware_id=CANONICAL_HWID,
        gpu_hardware_id=gpu_hardware_id,
    )


def identities():
    return (
        SimpleNamespace(id=APPLICATION_ID),
        SimpleNamespace(
            user_id=USER_ID,
            device_id=DEVICE_ID,
            auth_method=endpoints.model.AuthMethod.TOKEN_AUTH,
        ),
    )


@pytest.mark.asyncio
async def test_session_proven_v2_identity_is_canonicalized(monkeypatch):
    monkeypatch.setattr(endpoints.config, "V2_CONTROL_PLANE_ENABLED", True)
    monitor_events = []
    monkeypatch.setattr(
        endpoints,
        "emit_request_event",
        lambda _request, **kwargs: monitor_events.append(kwargs),
    )
    uow = FakeUow(
        {
            "id": DEVICE_ID,
            "hardware_id": PREVIOUS_HWID,
            "gpu_hardware_id": GPU_ID,
        }
    )
    application, user = identities()

    response = await endpoints.upgrade_v2_device_identity(
        make_request(), uow, application, user, migration_request()
    )

    assert response.success is True
    assert response.migrated is True
    assert uow.commit_count == 1
    updates = [item for item in uow.session.statements if "UPDATE device" in item[0]]
    assert len(updates) == 1
    assert updates[0][1]["hardware_id"] == CANONICAL_HWID
    assert "gpu_hardware_id" not in updates[0][1]
    audits = [
        item for item in uow.session.statements if "INSERT INTO audit_log" in item[0]
    ]
    assert len(audits) == 1
    assert audits[0][1]["previous_hardware_sha256"] != PREVIOUS_HWID
    assert "CAST(:previous_hardware_sha256 AS text)" in audits[0][0]
    assert "CAST(:canonical_hardware_sha256 AS text)" in audits[0][0]
    assert "CAST(:gpu_sha256 AS text)" in audits[0][0]
    assert monitor_events[0]["code"] == "v2_device_identity_canonicalized"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("hardware_id", "gpu_hardware_id", "expected_detail"),
    [
        ("hw2_" + "9" * 64, GPU_ID, "Current V2 device identity"),
        (PREVIOUS_HWID, "gpu2_" + "8" * 64, "GPU identity"),
    ],
)
async def test_canonical_upgrade_requires_exact_current_binding(
    monkeypatch, hardware_id, gpu_hardware_id, expected_detail
):
    monkeypatch.setattr(endpoints.config, "V2_CONTROL_PLANE_ENABLED", True)
    uow = FakeUow(
        {
            "id": DEVICE_ID,
            "hardware_id": hardware_id,
            "gpu_hardware_id": GPU_ID,
        }
    )
    application, user = identities()

    with pytest.raises(HTTPException) as failure:
        await endpoints.upgrade_v2_device_identity(
            make_request(),
            uow,
            application,
            user,
            migration_request(gpu_hardware_id),
        )

    assert failure.value.status_code == 409
    assert expected_detail in str(failure.value.detail)
    assert uow.commit_count == 0
    assert not any("UPDATE device" in item[0] for item in uow.session.statements)


@pytest.mark.asyncio
async def test_canonical_upgrade_is_idempotent(monkeypatch):
    monkeypatch.setattr(endpoints.config, "V2_CONTROL_PLANE_ENABLED", True)
    uow = FakeUow(
        {
            "id": DEVICE_ID,
            "hardware_id": CANONICAL_HWID,
            "gpu_hardware_id": GPU_ID,
        }
    )
    application, user = identities()

    response = await endpoints.upgrade_v2_device_identity(
        make_request(), uow, application, user, migration_request()
    )

    assert response.success is True
    assert response.migrated is False
    assert uow.commit_count == 0
    assert not any("UPDATE device" in item[0] for item in uow.session.statements)
