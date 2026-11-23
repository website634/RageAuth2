from datetime import datetime, timezone
from uuid import uuid4

from authgate.entrypoints.fastapi.api.ui_admin.endpoints.license import License


def test_license_response_exposes_creation_time_and_ip_history():
    created_at = datetime(2026, 7, 11, 9, 0, tzinfo=timezone.utc)
    last_seen_at = datetime(2026, 7, 11, 10, 0, tzinfo=timezone.utc)

    license_response = License(
        id=uuid4(),
        application_id=uuid4(),
        code="rage-test-key",
        created_at=created_at,
        is_credentials_license=True,
        limited_to_minutes=1440,
        activated_by_user_id=uuid4(),
        known_ip_addresses=[
            {"ip_address": "203.0.113.10", "last_seen_at": last_seen_at}
        ],
    )

    payload = license_response.model_dump(mode="json")

    assert payload["created_at"] == "2026-07-11T09:00:00Z"
    assert payload["known_ip_addresses"] == [
        {"ip_address": "203.0.113.10", "last_seen_at": "2026-07-11T10:00:00Z"}
    ]
