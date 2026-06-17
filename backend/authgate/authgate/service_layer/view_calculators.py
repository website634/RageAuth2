from datetime import UTC, datetime


def calculate_membership_is_active(active_until, is_lifetime):
    if is_lifetime:
        return True
    if active_until is None:
        return False
    return active_until >= datetime.now(UTC)
