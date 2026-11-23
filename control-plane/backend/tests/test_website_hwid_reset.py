import hashlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from authgate import config
from authgate.domain.protection import exceptions, model
from authgate.entrypoints.fastapi.api.website_hwid.dependencies import (
    _authenticate_website_hwid_request,
)

LEGACY_GPU_FINGERPRINT = "gpu_" + "a" * 64
OTHER_LEGACY_GPU_FINGERPRINT = "gpu_" + "b" * 64
THIRD_LEGACY_GPU_FINGERPRINT = "gpu_" + "c" * 64


class FakeSessionRepository:
    def __init__(self, sessions=None):
        self.sessions = list(sessions or [])
        self.deleted = []

    def get_active_sessions_for_user(self, user_id):
        return [session for session in self.sessions if session.user_id == user_id]

    def delete(self, session):
        self.deleted.append(session)
        self.sessions.remove(session)


class FakeRedisPipeline:
    def __init__(self):
        self.count = 0

    def incr(self, _key):
        return self

    def expire(self, _key, _seconds):
        return self

    def execute(self):
        self.count += 1
        return [self.count, True]


class FakeRedis:
    def __init__(self):
        self.pipeline_instance = FakeRedisPipeline()

    def pipeline(self, transaction=True):
        assert transaction is True
        return self.pipeline_instance


def make_user(gpu_hardware_id="GPU-BOUND"):
    application_id = uuid4()
    user_id = uuid4()
    device = model.Device(
        id=uuid4(),
        user_id=user_id,
        application_id=application_id,
        hardware_id="HWID-OLD",
        gpu_hardware_id=gpu_hardware_id,
        registered_at=datetime.now(UTC),
    )
    membership = model.Membership(
        id=uuid4(),
        user_id=user_id,
        application_id=application_id,
        adjustments=[],
        active_until=datetime.now(UTC) + timedelta(hours=1),
        is_lifetime=False,
    )
    user = model.User(
        id=user_id,
        application_id=application_id,
        credentials=model.LicenseCodeCredentials("test-key"),
        allowed_number_of_devices=1,
        allowed_number_of_simultaneous_sessions=1,
        registered_devices=[device],
        known_ip_addresses=[],
        membership=membership,
        is_deleted=False,
    )
    application = SimpleNamespace(
        settings=SimpleNamespace(use_device_authentication=True)
    )
    return application, user, device


def login(application, user, sessions, hardware_id, gpu_hardware_id):
    return model.login(
        application=application,
        user=user,
        duration_in_seconds=300,
        ip_address="203.0.113.10",
        user_agent="RageAuth HWID reset test",
        auth_method=model.AuthMethod.TOKEN_AUTH,
        hardware_id=hardware_id,
        gpu_hardware_id=gpu_hardware_id,
        session_repository=sessions,
    )


def test_pending_machine_hwid_rebind_preserves_gpu_and_revokes_old_session():
    application, user, device = make_user()
    existing_session = SimpleNamespace(user_id=user.id, device_id=device.id)
    sessions = FakeSessionRepository([existing_session])
    reset_at = datetime.now(UTC)

    assert device.mark_hardware_id_reset_pending(reset_at) is True
    user.membership.invalidate_sessions(reset_at)
    session = login(application, user, sessions, "HWID-NEW", "GPU-BOUND")

    assert device.hardware_id == "HWID-NEW"
    assert device.gpu_hardware_id == "GPU-BOUND"
    assert device.hardware_id_reset_at is None
    assert session.device_id == device.id
    assert sessions.deleted == [existing_session]


@pytest.mark.parametrize("gpu_hardware_id", [None, "GPU-WRONG"])
def test_pending_machine_hwid_rebind_rejects_missing_or_wrong_gpu(gpu_hardware_id):
    application, user, device = make_user()
    device.mark_hardware_id_reset_pending()

    with pytest.raises(exceptions.GpuHardwareIdMismatch):
        login(
            application,
            user,
            FakeSessionRepository(),
            "HWID-NEW",
            gpu_hardware_id,
        )

    assert device.hardware_id == "HWID-OLD"
    assert device.gpu_hardware_id == "GPU-BOUND"
    assert device.is_hardware_id_reset_pending is True


def test_normal_login_rejects_gpu_mismatch_for_an_existing_machine_hwid():
    application, user, _ = make_user()

    with pytest.raises(exceptions.GpuHardwareIdMismatch):
        login(
            application,
            user,
            FakeSessionRepository(),
            "HWID-OLD",
            "GPU-WRONG",
        )


def test_normal_login_accepts_legacy_gpu_variance_on_the_same_machine():
    application, user, device = make_user(gpu_hardware_id=LEGACY_GPU_FINGERPRINT)

    first_session = login(
        application,
        user,
        FakeSessionRepository(),
        "HWID-OLD",
        OTHER_LEGACY_GPU_FINGERPRINT,
    )
    second_session = login(
        application,
        user,
        FakeSessionRepository(),
        "HWID-OLD",
        THIRD_LEGACY_GPU_FINGERPRINT,
    )

    assert first_session.device_id == device.id
    assert second_session.device_id == device.id
    assert device.gpu_hardware_id == LEGACY_GPU_FINGERPRINT


@pytest.mark.parametrize(
    "gpu_hardware_id",
    [None, "gpu_not-a-sha256", "gpu2_" + "b" * 64],
)
def test_normal_login_rejects_non_legacy_gpu_variance(gpu_hardware_id):
    application, user, device = make_user(gpu_hardware_id=LEGACY_GPU_FINGERPRINT)

    with pytest.raises(exceptions.GpuHardwareIdMismatch):
        login(
            application,
            user,
            FakeSessionRepository(),
            "HWID-OLD",
            gpu_hardware_id,
        )

    assert device.gpu_hardware_id == LEGACY_GPU_FINGERPRINT


def test_pending_machine_rebind_requires_exact_legacy_gpu_fingerprint():
    application, user, device = make_user(gpu_hardware_id=LEGACY_GPU_FINGERPRINT)
    device.mark_hardware_id_reset_pending()

    with pytest.raises(exceptions.GpuHardwareIdMismatch):
        login(
            application,
            user,
            FakeSessionRepository(),
            "HWID-NEW",
            OTHER_LEGACY_GPU_FINGERPRINT,
        )

    assert device.hardware_id == "HWID-OLD"
    assert device.gpu_hardware_id == LEGACY_GPU_FINGERPRINT
    assert device.is_hardware_id_reset_pending is True


def test_legacy_device_without_gpu_can_rebind_and_records_the_first_gpu():
    application, user, device = make_user(gpu_hardware_id=None)
    device.mark_hardware_id_reset_pending()

    login(
        application,
        user,
        FakeSessionRepository(),
        "HWID-NEW",
        "GPU-FIRST",
    )

    assert device.hardware_id == "HWID-NEW"
    assert device.gpu_hardware_id == "GPU-FIRST"
    assert device.is_hardware_id_reset_pending is False


def make_request(token):
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/api/website/hwid-reset",
        "raw_path": b"/api/website/hwid-reset",
        "query_string": b"",
        "headers": [(b"authorization", f"Bearer {token}".encode())],
        "server": ("api.ragebyte.xyz", 443),
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope)


@pytest.mark.asyncio
async def test_website_api_accepts_only_the_hash_configured_server_side(monkeypatch):
    token = "rwh_" + "A" * 43
    monkeypatch.setattr(config, "WEBSITE_HWID_RESET_ENABLED", True)
    monkeypatch.setattr(
        config,
        "WEBSITE_HWID_RESET_API_KEY_SHA256",
        hashlib.sha256(token.encode()).hexdigest(),
    )
    monkeypatch.setattr(config, "WEBSITE_HWID_RESET_RATE_LIMIT_PER_MINUTE", 2)
    uow = SimpleNamespace(redis_client=FakeRedis())

    actor = await _authenticate_website_hwid_request(make_request(token), uow)

    assert actor.fingerprint == hashlib.sha256(token.encode()).hexdigest()[:16]
    with pytest.raises(HTTPException) as error:
        await _authenticate_website_hwid_request(make_request("rwh_" + "B" * 43), uow)
    assert error.value.status_code == 401


@pytest.mark.asyncio
async def test_website_api_rate_limit_fails_closed(monkeypatch):
    token = "rwh_" + "C" * 43
    monkeypatch.setattr(config, "WEBSITE_HWID_RESET_ENABLED", True)
    monkeypatch.setattr(
        config,
        "WEBSITE_HWID_RESET_API_KEY_SHA256",
        hashlib.sha256(token.encode()).hexdigest(),
    )
    monkeypatch.setattr(config, "WEBSITE_HWID_RESET_RATE_LIMIT_PER_MINUTE", 1)
    uow = SimpleNamespace(redis_client=FakeRedis())

    await _authenticate_website_hwid_request(make_request(token), uow)
    with pytest.raises(HTTPException) as error:
        await _authenticate_website_hwid_request(make_request(token), uow)
    assert error.value.status_code == 429
