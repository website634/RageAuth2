from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

from authgate import config


def public_session_id(session_token: str) -> str:
    key = hmac.new(
        config.SECRET_KEY.encode("utf-8"),
        b"rageauth/public-session-id/v1",
        hashlib.sha256,
    ).digest()
    return hmac.new(key, session_token.encode("utf-8"), hashlib.sha256).hexdigest()


def decode_session(raw: bytes | str) -> dict:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return json.loads(raw)


def _parse_datetime(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    parsed = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def derive_presence(session: dict, now: datetime | None = None) -> dict:
    now = (now or datetime.now(UTC)).astimezone(UTC)
    issued_at = _parse_datetime(session["issued_at"])
    expires_at = _parse_datetime(session["expires_at"])
    last_seen_at = _parse_datetime(session.get("last_seen_at")) or issued_at
    disconnected_at = _parse_datetime(session.get("disconnected_at"))
    timeout = timedelta(seconds=config.SESSION_PRESENCE_TIMEOUT_SECONDS)

    online = bool(
        disconnected_at is None
        and expires_at is not None
        and expires_at > now
        and last_seen_at is not None
        and last_seen_at >= now - timeout
    )
    if online:
        offline_since = None
    elif disconnected_at is not None:
        offline_since = disconnected_at
    elif expires_at is not None and expires_at <= now:
        offline_since = expires_at
    elif last_seen_at is not None:
        offline_since = last_seen_at + timeout
    else:
        offline_since = issued_at

    return {
        "online": online,
        "presence_status": "online" if online else "offline",
        "last_seen_at": last_seen_at,
        "offline_since": offline_since,
        "presence_timeout_seconds": config.SESSION_PRESENCE_TIMEOUT_SECONDS,
    }


def get_user_presence(redis_client, user_id, application_id=None) -> dict:
    return get_users_presence(redis_client, [user_id], application_id).get(
        str(user_id), _empty_user_presence()
    )


def get_users_presence(redis_client, user_ids, application_id=None) -> dict[str, dict]:
    identifiers = [str(user_id) for user_id in user_ids]
    result = {identifier: _empty_user_presence() for identifier in identifiers}
    if not identifiers:
        return result

    pipeline = redis_client.pipeline()
    for identifier in identifiers:
        pipeline.smembers(f"user_sessions:{identifier}")
    token_sets = pipeline.execute()

    token_owners: list[tuple[str, str]] = []
    for identifier, tokens in zip(identifiers, token_sets, strict=True):
        for token in tokens:
            decoded = token.decode("utf-8") if isinstance(token, bytes) else token
            token_owners.append((identifier, decoded))
    if not token_owners:
        return result

    pipeline = redis_client.pipeline()
    for _, token in token_owners:
        pipeline.get(f"session:{token}")
    raw_sessions = pipeline.execute()

    states_by_user: dict[str, list[dict]] = {
        identifier: [] for identifier in identifiers
    }
    now = datetime.now(UTC)
    for (identifier, _), raw in zip(token_owners, raw_sessions, strict=True):
        if not raw:
            continue
        try:
            session = decode_session(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError):
            continue
        if application_id is not None and session.get("application_id") != str(
            application_id
        ):
            continue
        states_by_user[identifier].append(derive_presence(session, now=now))

    for identifier, states in states_by_user.items():
        if states:
            result[identifier] = _aggregate_user_presence(states)
    return result


def _aggregate_user_presence(states: list[dict]) -> dict:
    online = any(state["online"] for state in states)
    last_seen_values = [
        state["last_seen_at"] for state in states if state["last_seen_at"] is not None
    ]
    offline_values = [
        state["offline_since"]
        for state in states
        if state["offline_since"] is not None
    ]
    return {
        "online": online,
        "presence_status": "online" if online else "offline",
        "session_last_seen_at": max(last_seen_values) if last_seen_values else None,
        "offline_since": None if online else (max(offline_values) if offline_values else None),
        "session_count": len(states),
        "presence_timeout_seconds": config.SESSION_PRESENCE_TIMEOUT_SECONDS,
    }


def _empty_user_presence() -> dict:
    return {
        "online": False,
        "presence_status": "offline",
        "session_last_seen_at": None,
        "offline_since": None,
        "session_count": 0,
        "presence_timeout_seconds": config.SESSION_PRESENCE_TIMEOUT_SECONDS,
    }
