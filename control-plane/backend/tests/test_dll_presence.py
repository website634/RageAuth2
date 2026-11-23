from types import SimpleNamespace
from uuid import UUID, uuid4

import fakeredis
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from authgate import config
from authgate.entrypoints.fastapi.dll_presence import (
    DllPresenceService,
    install_dll_presence_endpoint,
)

APPLICATION_ID = "d82ddb14-8cae-4a1d-aa5a-dad5d155aec4"
LICENSE_KEY = "arc-test-key"
HARDWARE_ID = "hw2_" + "a" * 64


class _ScalarResult:
    def scalar_one_or_none(self):
        return None


class _Session:
    def execute(self, *_args, **_kwargs):
        return _ScalarResult()


class _Repository:
    def __init__(self, value):
        self.value = value
        self.calls = []

    def get(self, identifier):
        self.calls.append(identifier)
        return self.value


class _LicenseRepository:
    def __init__(self, value):
        self.value = value
        self.calls = []

    def get_by_code(self, code, application_id):
        self.calls.append((code, application_id))
        if self.value is None:
            return None
        if self.value.code.casefold() != code.strip().casefold():
            return None
        return self.value


class _UserRepository:
    def __init__(self, value):
        self.value = value

    def get_by_license_id(self, license_id, application_id):
        return self.value

    def get_by_credentials(self, credentials, application_id):
        return self.value


class _BanRepository:
    def __init__(self, bans=None):
        self.bans = bans or []

    def get_bans_for_cross_ban(self, *_args):
        return self.bans


class _UnitOfWork:
    def __init__(self, application, license_obj, user, bans=None):
        self.applications = _Repository(application)
        self.licenses = _LicenseRepository(license_obj)
        self.users = _UserRepository(user)
        self.bans = _BanRepository(bans)
        self.session = _Session()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None


class _UnitOfWorkFactory:
    def __init__(self, uow, redis_client):
        self.uow = uow
        self.redis_client = redis_client

    def __call__(self):
        return self.uow


def _objects(*, gate_frozen=False, license_overrides=None, user_overrides=None):
    application = SimpleNamespace(
        id=UUID(APPLICATION_ID),
        is_license_gate_frozen=gate_frozen,
    )
    license_values = {
        "id": uuid4(),
        "code": LICENSE_KEY,
        "is_frozen": False,
        "is_banned": False,
        "activated": True,
    }
    license_values.update(license_overrides or {})
    license_obj = SimpleNamespace(**license_values)
    device = SimpleNamespace(id=uuid4(), hardware_id=HARDWARE_ID)
    membership_values = {"is_frozen": False, "is_active": True}
    membership_values.update(user_overrides or {})
    membership = SimpleNamespace(**membership_values)
    user = SimpleNamespace(id=uuid4(), membership=membership)
    user.get_registered_device_by_hardware_id = lambda value: (
        device if value == HARDWARE_ID else None
    )
    return application, license_obj, user


def _client(monkeypatch, *, application=None, license_obj=None, user=None, bans=None):
    monkeypatch.setattr(config, "DLL_PRESENCE_ENABLED", True)
    monkeypatch.setattr(config, "DLL_PRESENCE_APPLICATION_ID", APPLICATION_ID)
    monkeypatch.setattr(config, "DLL_PRESENCE_LEASE_SECONDS", 95)
    monkeypatch.setattr(config, "DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE", 12)
    monkeypatch.setattr(config, "DLL_PRESENCE_IP_RATE_LIMIT_PER_MINUTE", 240)
    if application is None and license_obj is None and user is None:
        application, license_obj, user = _objects()
    redis_client = fakeredis.FakeRedis()
    uow = _UnitOfWork(application, license_obj, user, bans=bans)
    factory = _UnitOfWorkFactory(uow, redis_client)
    app = FastAPI()
    install_dll_presence_endpoint(app, factory, redis_client)
    return TestClient(app), redis_client, uow


def test_presence_accepts_exact_form_and_records_short_lease(monkeypatch):
    client, redis_client, uow = _client(monkeypatch)

    response = client.post(
        "/arc-raiders/dll-presence",
        data={"key": LICENSE_KEY.upper(), "hwid": HARDWARE_ID},
    )

    assert response.status_code == 200
    assert response.json() == {"success": True, "message": "ok"}
    assert response.headers["cache-control"] == "no-store"
    assert uow.licenses.calls == [(LICENSE_KEY.upper(), APPLICATION_ID)]
    keys = [key.decode("utf-8") for key in redis_client.scan_iter("dll_presence:*")]
    presence_keys = [key for key in keys if ":rate:" not in key]
    assert len(presence_keys) == 2
    assert all(0 < redis_client.ttl(key) <= 95 for key in presence_keys)
    assert all(LICENSE_KEY not in key and HARDWARE_ID not in key for key in keys)


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ("key=x", "application/x-www-form-urlencoded"),
        ("key=x&hwid=y&extra=z", "application/x-www-form-urlencoded"),
        ("key=x&key=y&hwid=z", "application/x-www-form-urlencoded"),
        ("key=x&hwid=y", "application/json"),
        ("key=&hwid=y", "application/x-www-form-urlencoded"),
    ],
)
def test_presence_rejects_malformed_requests(monkeypatch, body, content_type):
    client, _redis_client, _uow = _client(monkeypatch)

    response = client.post(
        "/arc-raiders/dll-presence",
        content=body,
        headers={"content-type": content_type},
    )

    assert response.status_code == 400
    assert response.json() == {"success": False, "message": "invalid_request"}


@pytest.mark.parametrize(
    ("application_kwargs", "license_overrides", "user_overrides", "bans", "message"),
    [
        ({"gate_frozen": True}, {}, {}, [], "paused"),
        ({}, {"is_frozen": True}, {}, [], "paused"),
        ({}, {"is_banned": True}, {}, [], "banned"),
        ({}, {"activated": False}, {}, [], "inactive"),
        ({}, {}, {"is_frozen": True}, [], "paused"),
        ({}, {}, {"is_active": False}, [], "expired"),
        ({}, {}, {}, [SimpleNamespace(is_active=True)], "banned"),
    ],
)
def test_presence_enforces_authoritative_license_state(
    monkeypatch,
    application_kwargs,
    license_overrides,
    user_overrides,
    bans,
    message,
):
    application, license_obj, user = _objects(
        license_overrides=license_overrides,
        user_overrides=user_overrides,
        **application_kwargs,
    )
    client, _redis_client, _uow = _client(
        monkeypatch,
        application=application,
        license_obj=license_obj,
        user=user,
        bans=bans,
    )

    response = client.post(
        "/arc-raiders/dll-presence",
        data={"key": LICENSE_KEY, "hwid": HARDWARE_ID},
    )

    assert response.status_code == 200
    assert response.json() == {"success": False, "message": message}


def test_presence_rejects_a_different_hardware_id(monkeypatch):
    client, _redis_client, _uow = _client(monkeypatch)

    response = client.post(
        "/arc-raiders/dll-presence",
        data={"key": LICENSE_KEY, "hwid": "hw2_" + "b" * 64},
    )

    assert response.status_code == 200
    assert response.json() == {"success": False, "message": "hwid_mismatch"}


def test_presence_has_per_license_rate_limit(monkeypatch):
    client, _redis_client, _uow = _client(monkeypatch)
    monkeypatch.setattr(config, "DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE", 1)

    first = client.post(
        "/arc-raiders/dll-presence",
        data={"key": LICENSE_KEY, "hwid": HARDWARE_ID},
    )
    second = client.post(
        "/arc-raiders/dll-presence",
        data={"key": LICENSE_KEY, "hwid": HARDWARE_ID},
    )

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.json() == {"success": False, "message": "rate_limited"}
    assert second.headers["retry-after"] == "60"


def test_presence_uses_only_the_configured_application(monkeypatch):
    monkeypatch.setattr(config, "DLL_PRESENCE_APPLICATION_ID", APPLICATION_ID)
    monkeypatch.setattr(config, "DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE", 12)
    monkeypatch.setattr(config, "DLL_PRESENCE_IP_RATE_LIMIT_PER_MINUTE", 240)
    monkeypatch.setattr(config, "DLL_PRESENCE_LEASE_SECONDS", 95)
    application, license_obj, user = _objects()
    redis_client = fakeredis.FakeRedis()
    uow = _UnitOfWork(application, license_obj, user)
    service = DllPresenceService(_UnitOfWorkFactory(uow, redis_client), redis_client)

    assert service.check(LICENSE_KEY, HARDWARE_ID, "192.0.2.10") == "ok"
    assert uow.applications.calls == [APPLICATION_ID]
    assert uow.licenses.calls == [(LICENSE_KEY, APPLICATION_ID)]
