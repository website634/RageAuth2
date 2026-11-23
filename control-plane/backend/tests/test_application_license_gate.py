from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authgate.domain.protection import exceptions, model


class RejectUnexpectedSessionRead:
    def get(self, _session_token):
        raise AssertionError("A frozen application must reject before session lookup")


def test_application_gate_rejects_login_before_creating_a_session():
    application = SimpleNamespace(is_license_gate_frozen=True)

    with pytest.raises(exceptions.FrozenMembership):
        model.login(
            application=application,
            user=SimpleNamespace(),
            duration_in_seconds=300,
            ip_address="203.0.113.10",
            user_agent="RageAuth test",
            auth_method=model.AuthMethod.TOKEN_AUTH,
            hardware_id=None,
            gpu_hardware_id=None,
            session_repository=RejectUnexpectedSessionRead(),
        )


def test_application_gate_rejects_existing_sessions_before_redis_lookup():
    application = SimpleNamespace(is_license_gate_frozen=True)

    with pytest.raises(exceptions.FrozenMembership):
        model.authenticate_user(
            application,
            "stale-session",
            RejectUnexpectedSessionRead(),
        )


def test_effective_gate_time_keeps_active_membership_clock_paused():
    frozen_at = datetime.now(UTC)
    membership = model.Membership(
        id=uuid4(),
        user_id=uuid4(),
        application_id=uuid4(),
        adjustments=[],
        active_until=frozen_at + timedelta(hours=1),
        is_lifetime=False,
    )
    adjustment = model.MembershipAdminApiAdjustment(
        id=uuid4(),
        application_id=membership.application_id,
        membership_id=membership.id,
        adjustment_delta_minutes=30,
        occurred_at=frozen_at + timedelta(hours=2),
    )

    membership.adjust(adjustment, effective_reference_time=frozen_at)

    assert membership.active_until == frozen_at + timedelta(minutes=90)
    assert membership.remaining_seconds(reference_time=frozen_at) == 90 * 60
