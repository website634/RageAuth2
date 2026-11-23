from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authgate.domain.protection import commands, exceptions, model
from authgate.service_layer import handlers


class FakeSessionRepository:
    def __init__(self, sessions):
        self.sessions = {session.session_token: session for session in sessions}

    def get(self, session_token):
        return self.sessions.get(session_token)

    def add(self, session):
        self.sessions[session.session_token] = session


class FakeUserRepository:
    def __init__(self, user):
        self.user = user

    def get(self, user_id, application_id):
        if self.user.id == user_id and self.user.application_id == application_id:
            return self.user
        return None


class FakeSqlResult:
    def mappings(self):
        return self

    def one_or_none(self):
        return {
            "license_gate_frozen_at": None,
            "license_gate_updated_at": None,
            "license_gate_revision": None,
        }


class FakeSqlSession:
    def execute(self, *_args, **_kwargs):
        return FakeSqlResult()


class FakeUnitOfWork:
    def __init__(self, user, session):
        self.users = FakeUserRepository(user)
        self.sessions = FakeSessionRepository([session])
        self.session = FakeSqlSession()
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def commit(self):
        self.committed = True


def _state(*, membership_expires_in=timedelta(hours=1)):
    now = datetime.now(UTC)
    application_id = uuid4()
    user_id = uuid4()
    membership = model.Membership(
        id=uuid4(),
        user_id=user_id,
        application_id=application_id,
        adjustments=[],
        active_until=now + membership_expires_in,
        is_lifetime=False,
    )
    user = SimpleNamespace(
        id=user_id,
        application_id=application_id,
        membership=membership,
    )
    session = model.Session(
        session_token="old-core-session-token",
        application_id=application_id,
        user_id=user_id,
        issued_at=now - timedelta(minutes=4),
        expires_at=now + timedelta(minutes=1),
        ip_address="127.0.0.1",
        user_agent="gateway-test",
        auth_method=model.AuthMethod.TOKEN_AUTH,
        device_id=uuid4(),
    )
    return user, session


def test_core_session_rotation_preserves_identity_and_renews_expiry():
    user, original = _state()
    before = datetime.now(UTC)

    replacement = model.rotate_session(original, user, duration_in_seconds=300)

    assert replacement.session_token != original.session_token
    assert len(replacement.session_token) == 43
    assert replacement.application_id == original.application_id
    assert replacement.user_id == original.user_id
    assert replacement.device_id == original.device_id
    assert replacement.auth_method == original.auth_method
    assert replacement.ip_address == original.ip_address
    assert replacement.user_agent == original.user_agent
    assert replacement.issued_at >= before
    assert replacement.expires_at == replacement.issued_at + timedelta(seconds=300)
    assert replacement.last_seen_at == replacement.issued_at
    assert replacement.disconnected_at is None


def test_core_session_rotation_is_capped_by_membership_expiry():
    user, original = _state(membership_expires_in=timedelta(seconds=30))

    replacement = model.rotate_session(original, user, duration_in_seconds=300)

    assert replacement.expires_at == user.membership.active_until


def test_core_session_rotations_never_extend_absolute_expiry():
    user, original = _state()
    deadline = datetime.now(UTC) + timedelta(seconds=20)
    original.absolute_expires_at = deadline

    first = model.rotate_session(original, user, duration_in_seconds=300)
    second = model.rotate_session(first, user, duration_in_seconds=300)
    assert first.absolute_expires_at == second.expires_at == deadline

    second.absolute_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    with pytest.raises(exceptions.SessionExpired):
        model.rotate_session(second, user, duration_in_seconds=300)


def test_core_renewal_denies_license_ban_flag_without_minting_token():
    user, original = _state()
    user.license_id = uuid4()
    uow = FakeUnitOfWork(user, original)
    uow.licenses = SimpleNamespace(get=lambda *_: SimpleNamespace(is_banned=True))
    command = commands.RotateSession(
        application_id=original.application_id,
        session_token=original.session_token,
        duration_in_seconds=300,
    )
    with pytest.raises(exceptions.BannedLicense):
        handlers.rotate_session(command, uow)
    assert not uow.committed
    assert list(uow.sessions.sessions) == [original.session_token]


def test_login_and_existing_core_session_deny_the_stored_license_ban():
    user, original = _state()
    user.license_id = uuid4()
    user.credentials = model.LicenseCodeCredentials(license_code="fixture")
    user.record_ip_address = lambda _: None
    uow = FakeUnitOfWork(user, original)
    application = SimpleNamespace(
        id=user.application_id,
        settings=SimpleNamespace(enable_token_auth=True, enable_legacy_auth=False),
    )
    uow.applications = SimpleNamespace(get=lambda _: application)
    uow.users.get_by_credentials = lambda *_: user
    uow.licenses = SimpleNamespace(get=lambda *_: SimpleNamespace(is_banned=True))
    with pytest.raises(exceptions.BannedLicense):
        handlers.login(
            SimpleNamespace(
                credentials=user.credentials,
                application_id=user.application_id,
                ip_address="192.0.2.10",
            ),
            uow,
            None,
        )
    with pytest.raises(exceptions.BannedLicense):
        handlers.authenticate_user(
            SimpleNamespace(
                authenticated_application=application,
                session_token=original.session_token,
            ),
            uow,
        )
    assert list(uow.sessions.sessions) == [original.session_token]


def test_ban_write_invalidates_old_sessions_even_after_unban():
    user, original = _state()
    license_id = uuid4()
    uow = FakeUnitOfWork(user, original)
    uow.users.get_by_license_id = lambda *_: user
    uow.sessions.get_active_sessions_for_user = lambda *_: [original]
    deleted = []
    uow.sessions.delete = deleted.append

    handlers.revoke_license_user_sessions(uow, user.application_id, license_id)

    assert deleted == [original]
    assert user.membership.invalidates_session_issued_at(original.issued_at)
    assert not user.membership.invalidates_session_issued_at(datetime.now(UTC) + timedelta(seconds=1))


def test_core_session_rotation_rejects_invalidated_membership():
    user, original = _state()
    user.membership.session_invalid_before = original.issued_at

    with pytest.raises(exceptions.InvalidSessionToken):
        model.rotate_session(original, user, duration_in_seconds=300)


def test_core_session_rotation_rejects_frozen_membership():
    user, original = _state()
    user.membership.frozen_at = datetime.now(UTC)
    user.membership.frozen_by_license_id = uuid4()

    with pytest.raises(exceptions.FrozenMembership):
        model.rotate_session(original, user, duration_in_seconds=300)


@pytest.mark.parametrize("session_state", ["expired", "disconnected"])
def test_core_session_rotation_rejects_dead_session(session_state):
    user, original = _state()
    if session_state == "expired":
        original.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        expected_exception = exceptions.SessionExpired
    else:
        original.disconnect()
        expected_exception = exceptions.InvalidSessionToken

    with pytest.raises(expected_exception):
        model.rotate_session(original, user, duration_in_seconds=300)


def test_rotation_handler_stages_replacement_without_destroying_handoff_token():
    user, original = _state()
    uow = FakeUnitOfWork(user, original)

    replacement_token = handlers.rotate_session(
        commands.RotateSession(
            application_id=original.application_id,
            session_token=original.session_token,
            duration_in_seconds=300,
        ),
        uow,
    )

    assert uow.committed is True
    assert uow.sessions.get(original.session_token) is original
    assert uow.sessions.get(replacement_token) is not None
    assert replacement_token != original.session_token


def test_rotation_handler_rejects_cross_application_token_use():
    user, original = _state()
    uow = FakeUnitOfWork(user, original)

    with pytest.raises(exceptions.InvalidSessionToken):
        handlers.rotate_session(
            commands.RotateSession(
                application_id=uuid4(),
                session_token=original.session_token,
                duration_in_seconds=300,
            ),
            uow,
        )

    assert len(uow.sessions.sessions) == 1
    assert uow.committed is False
