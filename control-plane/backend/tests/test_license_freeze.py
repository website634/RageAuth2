from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authgate.domain.protection import exceptions, model
from authgate.service_layer import view_calculators


class FakeSessionRepository:
    def __init__(self, sessions=None):
        self.sessions = list(sessions or [])
        self.deleted = []

    def get_active_sessions_for_user(self, user_id):
        return list(self.sessions)

    def delete(self, session):
        self.deleted.append(session)
        self.sessions.remove(session)


def make_membership(active_until, is_lifetime=False):
    return model.Membership(
        id=uuid4(),
        user_id=uuid4(),
        application_id=uuid4(),
        adjustments=[],
        active_until=active_until,
        is_lifetime=is_lifetime,
    )


def make_license():
    return model.License(
        id=uuid4(),
        application_id=uuid4(),
        code=f"freeze-unit-{uuid4()}",
        is_credentials_license=True,
        limited_to_minutes=60,
        activated=False,
        is_deleted=False,
    )


def test_license_level_freeze_supports_unused_and_expired_license_states():
    frozen_at = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
    license = make_license()

    license.freeze(frozen_at)

    assert license.is_frozen is True
    assert license.frozen_at == frozen_at
    with pytest.raises(exceptions.MembershipAlreadyFrozen):
        license.freeze(frozen_at)

    license.unfreeze()

    assert license.is_frozen is False
    assert license.frozen_at is None
    with pytest.raises(exceptions.MembershipNotFrozen):
        license.unfreeze()


def test_freeze_and_unfreeze_preserve_exact_remaining_time_and_revoke_sessions():
    frozen_at = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
    original_expiry = frozen_at + timedelta(hours=1)
    membership = make_membership(original_expiry)
    user = SimpleNamespace(id=membership.user_id, membership=membership)
    license = SimpleNamespace(id=uuid4(), activated=True)
    active_session = SimpleNamespace(session_token="active-session")
    sessions = FakeSessionRepository([active_session])

    model.freeze_activated_license(license, user, sessions, frozen_at)

    assert membership.is_frozen is True
    assert membership.is_active is False
    assert membership.frozen_by_license_id == license.id
    assert membership.session_invalid_before == frozen_at
    assert membership.remaining_seconds() == 3600
    assert sessions.deleted == [active_session]

    unfrozen_at = frozen_at + timedelta(days=2, minutes=15)
    model.unfreeze_activated_license(license, user, unfrozen_at)

    assert membership.is_frozen is False
    assert membership.frozen_at is None
    assert membership.frozen_by_license_id is None
    assert membership.session_invalid_before == unfrozen_at
    assert membership.invalidates_session_issued_at(frozen_at - timedelta(seconds=1))
    assert membership.invalidates_session_issued_at(unfrozen_at)
    assert not membership.invalidates_session_issued_at(
        unfrozen_at + timedelta(seconds=1)
    )
    assert membership.active_until == original_expiry + (unfrozen_at - frozen_at)
    assert membership.remaining_seconds(unfrozen_at) == 3600


def test_time_adjustments_while_frozen_extend_the_preserved_balance():
    frozen_at = datetime(2030, 2, 1, 8, 0, tzinfo=UTC)
    membership = make_membership(frozen_at + timedelta(minutes=60))
    license_id = uuid4()
    membership.freeze(license_id, frozen_at)
    adjustment = model.MembershipAdminApiAdjustment(
        id=uuid4(),
        application_id=membership.application_id,
        membership_id=membership.id,
        adjustment_delta_minutes=15,
        occurred_at=frozen_at + timedelta(minutes=30),
    )

    membership.adjust(adjustment)

    assert membership.remaining_seconds() == 75 * 60
    unfrozen_at = frozen_at + timedelta(hours=5)
    membership.unfreeze(license_id, unfrozen_at)
    assert membership.remaining_seconds(unfrozen_at) == 75 * 60


def test_freeze_state_rejects_invalid_transitions_and_expired_memberships():
    now = datetime(2030, 3, 1, 9, 0, tzinfo=UTC)
    expired = make_membership(now - timedelta(seconds=1))
    with pytest.raises(exceptions.InactiveMembership):
        expired.freeze(uuid4(), now)

    membership = make_membership(now + timedelta(hours=1))
    first_license_id = uuid4()
    membership.freeze(first_license_id, now)

    with pytest.raises(exceptions.MembershipAlreadyFrozen):
        membership.freeze(first_license_id, now)
    with pytest.raises(exceptions.MembershipFrozenByAnotherLicense):
        membership.freeze(uuid4(), now)
    with pytest.raises(exceptions.MembershipFrozenByAnotherLicense):
        membership.unfreeze(uuid4(), now)

    membership.unfreeze(first_license_id, now)
    with pytest.raises(exceptions.MembershipNotFrozen):
        membership.unfreeze(first_license_id, now)


def test_lifetime_license_can_be_frozen_without_creating_an_expiry():
    now = datetime(2030, 4, 1, 10, 0, tzinfo=UTC)
    membership = make_membership(None, is_lifetime=True)
    license_id = uuid4()

    membership.freeze(license_id, now)
    assert membership.is_active is False
    assert membership.remaining_seconds() is None

    membership.unfreeze(license_id, now + timedelta(days=30))
    assert membership.is_active is True
    assert membership.active_until is None
    assert membership.remaining_seconds() is None


def test_frozen_membership_is_denied_before_a_loader_session_is_created():
    now = datetime.now(UTC)
    membership = make_membership(now + timedelta(hours=1))
    membership.freeze(uuid4(), now)
    user = SimpleNamespace(id=membership.user_id, membership=membership)
    application = SimpleNamespace(
        settings=SimpleNamespace(use_device_authentication=False)
    )

    with pytest.raises(exceptions.FrozenMembership):
        model.login(
            application=application,
            user=user,
            duration_in_seconds=300,
            ip_address="203.0.113.10",
            user_agent="RageAuth test",
            auth_method=model.AuthMethod.TOKEN_AUTH,
            hardware_id=None,
            gpu_hardware_id=None,
            session_repository=FakeSessionRepository(),
        )


def test_view_calculators_snapshot_time_at_the_freeze_timestamp():
    frozen_at = datetime(2030, 5, 1, 12, 0, tzinfo=UTC)
    active_until = frozen_at + timedelta(seconds=1234)

    assert (
        view_calculators.calculate_membership_is_active(
            active_until,
            False,
            frozen_at,
        )
        is False
    )
    assert (
        view_calculators.calculate_membership_remaining_seconds(
            active_until,
            False,
            frozen_at,
        )
        == 1234
    )
