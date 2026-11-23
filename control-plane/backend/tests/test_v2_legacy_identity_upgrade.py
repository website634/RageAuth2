from types import SimpleNamespace
from uuid import UUID

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from authgate.entrypoints.fastapi.api.integration import endpoints


APPLICATION_ID = UUID("11111111-2222-4333-8444-555555555555")
USER_ID = UUID("66666666-7777-4888-9999-aaaaaaaaaaaa")
DEVICE_ID = UUID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
LEGACY_HWID = "hw_" + "1" * 64
LEGACY_GPU = "gpu_" + "2" * 64
V2_HWID = "hw2_" + "3" * 64
V2_GPU = "gpu2_" + "4" * 64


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
        self.rollback_count = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.rollback_count += 1

    def commit(self):
        self.commit_count += 1


def request():
    value = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/integration/auth/upgrade_legacy_device_identity",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 45678),
            "scheme": "https",
            "server": ("rageauth-core", 443),
        }
    )
    value.state.request_id = "migration-test-request"
    return value


def migration_request():
    return endpoints.UpgradeLegacyDeviceIdentityRequest(
        legacy_hardware_id=LEGACY_HWID,
        legacy_gpu_hardware_id=LEGACY_GPU,
        hardware_id=V2_HWID,
        gpu_hardware_id=V2_GPU,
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
async def test_session_proven_legacy_identity_is_upgraded_once(monkeypatch):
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
            "hardware_id": LEGACY_HWID,
            "gpu_hardware_id": LEGACY_GPU,
        }
    )
    application, user = identities()

    response = await endpoints.upgrade_legacy_device_identity(
        request(), uow, application, user, migration_request()
    )

    assert response.success is True
    assert response.migrated is True
    assert response.device_id == DEVICE_ID
    assert uow.commit_count == 1
    updates = [item for item in uow.session.statements if "UPDATE device" in item[0]]
    assert len(updates) == 1
    assert updates[0][1]["hardware_id"] == V2_HWID
    assert updates[0][1]["gpu_hardware_id"] == V2_GPU
    audits = [item for item in uow.session.statements if "INSERT INTO audit_log" in item[0]]
    assert len(audits) == 1
    audit_parameters = audits[0][1]
    assert audit_parameters["legacy_hardware_sha256"] != LEGACY_HWID
    assert audit_parameters["legacy_gpu_sha256"] != LEGACY_GPU
    assert len(audit_parameters["legacy_hardware_sha256"]) == 64
    assert "CAST(:legacy_hardware_sha256 AS text)" in audits[0][0]
    assert "CAST(:legacy_gpu_exact_match AS boolean)" in audits[0][0]
    assert "CAST(:v2_hardware_sha256 AS text)" in audits[0][0]
    assert monitor_events[0]["code"] == "v2_device_identity_upgraded"


@pytest.mark.asyncio
async def test_legacy_upgrade_rejects_a_different_machine(monkeypatch):
    monkeypatch.setattr(endpoints.config, "V2_CONTROL_PLANE_ENABLED", True)
    uow = FakeUow(
        {
            "id": DEVICE_ID,
            "hardware_id": "hw_" + "9" * 64,
            "gpu_hardware_id": LEGACY_GPU,
        }
    )
    application, user = identities()

    with pytest.raises(HTTPException) as failure:
        await endpoints.upgrade_legacy_device_identity(
            request(), uow, application, user, migration_request()
        )

    assert failure.value.status_code == 409
    assert uow.commit_count == 0
    assert not any("UPDATE device" in item[0] for item in uow.session.statements)


@pytest.mark.asyncio
async def test_legacy_upgrade_rejects_v2_identity_collisions(monkeypatch):
    monkeypatch.setattr(endpoints.config, "V2_CONTROL_PLANE_ENABLED", True)
    uow = FakeUow(
        {
            "id": DEVICE_ID,
            "hardware_id": LEGACY_HWID,
            "gpu_hardware_id": LEGACY_GPU,
        },
        collision=True,
    )
    application, user = identities()

    with pytest.raises(HTTPException) as failure:
        await endpoints.upgrade_legacy_device_identity(
            request(), uow, application, user, migration_request()
        )

    assert failure.value.status_code == 409
    assert uow.commit_count == 0


@pytest.mark.asyncio
async def test_legacy_upgrade_requires_a_token_authenticated_session(monkeypatch):
    monkeypatch.setattr(endpoints.config, "V2_CONTROL_PLANE_ENABLED", True)
    uow = FakeUow(
        {
            "id": DEVICE_ID,
            "hardware_id": LEGACY_HWID,
            "gpu_hardware_id": LEGACY_GPU,
        }
    )
    application, user = identities()
    user.auth_method = endpoints.model.AuthMethod.LEGACY_AUTH

    with pytest.raises(HTTPException) as failure:
        await endpoints.upgrade_legacy_device_identity(
            request(), uow, application, user, migration_request()
        )

    assert failure.value.status_code == 409
    assert uow.session.statements == []


@pytest.mark.asyncio
async def test_legacy_upgrade_is_hidden_when_v2_control_plane_is_disabled(
    monkeypatch,
):
    monkeypatch.setattr(endpoints.config, "V2_CONTROL_PLANE_ENABLED", False)
    uow = FakeUow(
        {
            "id": DEVICE_ID,
            "hardware_id": LEGACY_HWID,
            "gpu_hardware_id": LEGACY_GPU,
        }
    )
    application, user = identities()

    with pytest.raises(HTTPException) as failure:
        await endpoints.upgrade_legacy_device_identity(
            request(), uow, application, user, migration_request()
        )

    assert failure.value.status_code == 404
    assert uow.session.statements == []
