from datetime import UTC, datetime, timedelta
import json
from uuid import uuid4

import pytest

from authgate import config
from authgate.adapters.repositories import RedisSessionRepository
from authgate.domain.protection import exceptions
from authgate.domain.protection.model import AuthMethod, Session, authenticate_user
from authgate.entrypoints.fastapi.session_presence import (
    derive_presence,
    public_session_id,
)


def _session(now: datetime) -> Session:
    return Session(
        session_token="raw-bearer-session-token",
        application_id=uuid4(),
        user_id=uuid4(),
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        ip_address="127.0.0.1",
        user_agent="test",
        auth_method=AuthMethod.TOKEN_AUTH,
        device_id=uuid4(),
    )


def test_presence_is_server_derived_from_last_seen_and_disconnect(monkeypatch):
    monkeypatch.setattr(config, "SESSION_PRESENCE_TIMEOUT_SECONDS", 75)
    now = datetime(2026, 7, 10, 12, 0, tzinfo=UTC)
    session = _session(now)

    recent = derive_presence(
        _session_dict(session),
        now=now + timedelta(seconds=60),
    )
    stale = derive_presence(_session_dict(session), now=now + timedelta(seconds=76))
    disconnected = _session_dict(session)
    disconnected["disconnected_at"] = (now + timedelta(seconds=10)).isoformat()
    explicit = derive_presence(disconnected, now=now + timedelta(seconds=11))

    assert recent["online"] is True
    assert stale["presence_status"] == "offline"
    assert stale["offline_since"] == now + timedelta(seconds=75)
    assert explicit["online"] is False
    assert explicit["offline_since"] == now + timedelta(seconds=10)


def test_public_session_id_never_exposes_bearer_token():
    token = "sensitive-bearer-value"
    public_id = public_session_id(token)

    assert len(public_id) == 64
    assert public_id != token
    assert token not in public_id
    assert public_id == public_session_id(token)
    assert public_id != public_session_id(token + "x")


def test_session_deserialization_is_backward_compatible():
    now = datetime.now(UTC)
    session = _session(now)
    legacy = _session_dict(session)
    legacy.pop("last_seen_at")
    legacy.pop("disconnected_at")

    restored = _repository()._deserialize(json.dumps(legacy))

    assert restored.last_seen_at == restored.issued_at
    assert restored.disconnected_at is None


def test_disconnected_session_cannot_authenticate():
    now = datetime.now(UTC)
    session = _session(now)
    session.disconnect(now)
    application = type(
        "Application",
        (),
        {
            "id": session.application_id,
            "settings": type(
                "Settings",
                (),
                {"enable_token_auth": True, "enable_legacy_auth": False},
            )(),
        },
    )()
    repository = type("Repository", (), {"get": lambda self, token: session})()

    with pytest.raises(exceptions.InvalidSessionToken):
        authenticate_user(application, session.session_token, repository)


def _repository() -> RedisSessionRepository:
    return RedisSessionRepository(redis_pipeline=None, redis_client=None)


def _serialized(session: Session) -> str:
    return _repository()._serialize(session)[0]


def _session_dict(session: Session) -> dict:
    return json.loads(_serialized(session))
