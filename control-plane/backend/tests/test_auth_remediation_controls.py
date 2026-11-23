from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authgate.adapters.nonce_manager import RedisNonceManager
from authgate.domain.protection import license_codes, model
from authgate.views import integration


def test_signed_request_retention_is_based_on_signed_timestamp(monkeypatch):
    now = datetime(2026, 11, 22, 12, tzinfo=UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setattr(model, "datetime", Clock)
    window = timedelta(seconds=model.REQUEST_SIGNING_WINDOW_SECONDS)
    signed_at = now + window
    app = SimpleNamespace(
        id=uuid4(), settings=SimpleNamespace(enable_request_signing=True),
        keys=SimpleNamespace(request_signing_key="fixture"),
    )
    recorded = []
    model.verify_request_signature(
        app,
        SimpleNamespace(timestamp=signed_at, nonce="fixture", signature="fixture"),
        SimpleNamespace(to_canonical_string=lambda: "fixture"),
        SimpleNamespace(generate_signature=lambda *_: "fixture", verify_signature=lambda *_: True),
        SimpleNamespace(
            is_nonce_used=lambda _: False,
            store_nonce=lambda nonce, expiry: recorded.append((nonce, expiry)) or True,
        ),
    )
    assert recorded == [(f"{app.id}:fixture", signed_at + window + timedelta(seconds=1))]


def test_redis_nonce_requires_atomic_reservation_and_positive_ttl():
    writes = []
    manager = RedisNonceManager(
        SimpleNamespace(set=lambda *args, **kwargs: writes.append((args, kwargs)) or False)
    )
    assert not manager.store_nonce("fixture", datetime.now(UTC) + timedelta(seconds=4))
    assert writes[0][1]["nx"] is True
    assert writes[0][1]["ex"] >= 1
    assert not manager.store_nonce("expired", datetime.now(UTC) - timedelta(seconds=1))
    assert len(writes) == 1


@pytest.mark.parametrize(
    ("alphabet", "minimum"), [("lower_alnum", 16), ("numbers", 25), ("mixed_alnum", 17)]
)
def test_generator_budgets_folded_min_entropy(alphabet, minimum):
    assert len(license_codes.make_license_code(
        pattern="x" * minimum, character_set_name=alphabet
    )) == minimum
    with pytest.raises(ValueError, match="80 bits"):
        license_codes.make_license_code(
            prefix="predictable-", pattern="x" * (minimum - 1), character_set_name=alphabet
        )


@pytest.mark.parametrize("credential_type", ["license_code", "username_password"])
def test_client_user_view_returns_username_without_a_reusable_license(credential_type):
    user_id = uuid4()
    row = {
        "user_id": user_id,
        "credential_type": credential_type,
        "username": "normal-user",
        "license_code": "fixture-must-not-appear",
        "active_until": datetime.now(UTC) + timedelta(days=1),
        "is_lifetime": False,
        "frozen_at": None,
        "frozen_by_license_id": None,
    }

    class UnitOfWork:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        session = SimpleNamespace(execute=lambda *_: SimpleNamespace(
            mappings=lambda: SimpleNamespace(one_or_none=lambda: row)
        ))

    result = integration.get_user(uuid4(), user_id, UnitOfWork())
    expected = "normal-user" if credential_type == "username_password" else f"license-user-{user_id}"
    assert result["username"] == expected
    assert row["license_code"] not in str(result)
