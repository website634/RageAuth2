from datetime import UTC, datetime


def calculate_membership_is_active(active_until, is_lifetime, frozen_at=None):
    if frozen_at is not None:
        return False
    if is_lifetime:
        return True
    if active_until is None:
        return False
    return active_until >= datetime.now(UTC)


def calculate_membership_remaining_seconds(
    active_until,
    is_lifetime,
    frozen_at=None,
):
    if is_lifetime:
        return None
    if active_until is None:
        return 0
    reference_time = frozen_at or datetime.now(UTC)
    return max(0, int((active_until - reference_time).total_seconds()))
