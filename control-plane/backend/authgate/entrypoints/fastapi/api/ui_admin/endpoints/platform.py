from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
from datetime import UTC, datetime
from urllib.parse import urlparse
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, PositiveInt, field_validator
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from authgate import config
from authgate.adapters.secret_crypto import SecretCrypto
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork
from authgate.entrypoints.fastapi.session_presence import (
    decode_session,
    derive_presence,
    stored_public_session_id,
)
from authgate.monitoring import queue_audit_monitor_event

router = APIRouter()
_secret_crypto = SecretCrypto(config.SECRET_CRYPTO_MASTER_KEY_B64)


class ManagementTokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(default_factory=list)
    expires_at: datetime | None = None


class ManagementToken(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    token_prefix: str
    scopes: list[str]
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class CreatedManagementToken(ManagementToken):
    token: str


class SubscriptionPlanIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str | None = Field(None, max_length=500)
    limited_to_minutes: PositiveInt | None = None
    price_cents: int = Field(default=0, ge=0)
    currency: str = Field(default="USD", min_length=3, max_length=3)
    is_active: bool = True


class SubscriptionPlan(SubscriptionPlanIn):
    id: UUID
    application_id: UUID
    created_at: datetime


class ChatChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    topic: str | None = Field(None, max_length=500)
    is_active: bool = True


class ChatChannel(ChatChannelIn):
    id: UUID
    application_id: UUID
    created_at: datetime


class ChatMessageIn(BaseModel):
    author_type: str = Field(default="admin", min_length=1, max_length=32)
    author_name: str = Field(default="Admin", min_length=1, max_length=100)
    body: str = Field(min_length=1, max_length=5000)


class ChatMessage(ChatMessageIn):
    id: UUID
    application_id: UUID
    channel_id: UUID
    created_at: datetime


def _validate_webhook_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Webhook URL must be an absolute HTTP or HTTPS URL")
    if config.WEBHOOK_REQUIRE_HTTPS and parsed.scheme != "https":
        raise ValueError("Webhook URL must use HTTPS")
    if parsed.username or parsed.password:
        raise ValueError("Webhook URL must not contain embedded credentials")

    host = parsed.hostname
    if not host:
        raise ValueError("Webhook URL must include a host")

    blocked_hostnames = {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
    }
    lowered_host = host.lower().rstrip(".")
    if lowered_host in blocked_hostnames or lowered_host.endswith(
        (".localhost", ".local", ".internal")
    ):
        if not config.WEBHOOK_ALLOW_PRIVATE_URLS:
            raise ValueError("Webhook URL must not target a private or local host")

    try:
        ip = ipaddress.ip_address(lowered_host)
    except ValueError:
        return value

    if not config.WEBHOOK_ALLOW_PRIVATE_URLS and (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValueError("Webhook URL must not target a private or local address")
    return value


class WebhookIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    url: str = Field(min_length=1, max_length=2000)
    secret: str | None = Field(default=None, max_length=128)
    event_types: list[str] = Field(default_factory=list, max_length=50)
    is_active: bool = True

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _validate_webhook_url(value)


class Webhook(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    url: str
    event_types: list[str]
    is_active: bool
    last_status: str | None
    last_delivery_at: datetime | None
    created_at: datetime


class AppLogIn(BaseModel):
    level: str = Field(default="info", min_length=1, max_length=16)
    source: str = Field(default="admin", min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=5000)
    context: dict = Field(default_factory=dict)


class AppLog(AppLogIn):
    id: UUID
    application_id: UUID
    created_at: datetime


class AuditLog(BaseModel):
    id: UUID
    application_id: UUID
    actor_type: str
    actor_id: str | None
    action: str
    target_type: str
    target_id: str | None
    metadata: dict
    ip_address: str | None
    created_at: datetime


class AuditLogIn(BaseModel):
    actor_type: str = Field(default="admin", min_length=1, max_length=32)
    actor_id: str | None = Field(default=None, max_length=100)
    action: str = Field(min_length=1, max_length=100)
    target_type: str = Field(min_length=1, max_length=100)
    target_id: str | None = Field(default=None, max_length=100)
    metadata: dict = Field(default_factory=dict)
    ip_address: str | None = Field(default=None, max_length=45)


class WhitelistEntryIn(BaseModel):
    type: str = Field(min_length=1, max_length=32)
    identifier: str = Field(min_length=1, max_length=255)
    note: str | None = Field(default=None, max_length=500)
    is_active: bool = True


class WhitelistEntry(WhitelistEntryIn):
    id: UUID
    application_id: UUID
    created_at: datetime


class ActiveSession(BaseModel):
    session_id: str
    application_id: UUID
    user_id: UUID
    username: str | None
    credential_type: str | None
    issued_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    auth_method: str
    device_id: UUID | None
    hardware_id: str | None
    gpu_hardware_id: str | None
    online: bool
    presence_status: str
    last_seen_at: datetime
    offline_since: datetime | None
    presence_timeout_seconds: int


def _json(value) -> str:
    return json.dumps(value)


def _row(row):
    if row is None:
        return None
    return dict(row)


def _commit_or_409(
    uow, message: str = "A record with the same unique fields already exists"
) -> None:
    try:
        uow.commit()
    except IntegrityError:
        raise HTTPException(status_code=409, detail=message)


def _write_audit(
    uow,
    application_id: UUID,
    action: str,
    target_type: str,
    target_id: UUID | str | None = None,
    metadata: dict | None = None,
    actor_type: str = "admin",
) -> None:
    audit_metadata = metadata or {}
    uow.session.execute(
        text("""
            INSERT INTO audit_log (
                id, application_id, actor_type, action, target_type, target_id, metadata
            )
            VALUES (
                :id, :application_id, :actor_type, :action, :target_type, :target_id,
                CAST(:metadata AS jsonb)
            )
            """),
        {
            "id": uuid4(),
            "application_id": application_id,
            "actor_type": actor_type,
            "action": action,
            "target_type": target_type,
            "target_id": str(target_id) if target_id else None,
            "metadata": _json(audit_metadata),
        },
    )
    queue_audit_monitor_event(
        uow,
        application_id=str(application_id),
        actor_type=actor_type,
        actor_id=None,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id else None,
        metadata=audit_metadata,
    )


async def _get_token(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> ManagementToken:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, token_prefix, scopes, expires_at,
                           revoked_at, last_used_at, created_at
                    FROM management_token
                    WHERE application_id = :application_id AND id = :id
                    """),
                {"application_id": application_id, "id": id},
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "Token not found")
    return _row(row)


@router.get("/{application_id}/tokens", status_code=200)
async def list_tokens(
    uow: SqlAlchemyUnitOfWork, application_id: UUID
) -> list[ManagementToken]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, token_prefix, scopes, expires_at,
                           revoked_at, last_used_at, created_at
                    FROM management_token
                    WHERE application_id = :application_id
                    ORDER BY created_at DESC
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/tokens", status_code=200)
async def create_token(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    data: ManagementTokenIn,
) -> CreatedManagementToken:
    token = f"rga_{secrets.token_urlsafe(32)}"
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    obj_id = uuid4()
    with uow:
        uow.session.execute(
            text("""
                INSERT INTO management_token (
                    id, application_id, name, token_hash, token_prefix, scopes, expires_at
                )
                VALUES (
                    :id, :application_id, :name, :token_hash, :token_prefix,
                    CAST(:scopes AS jsonb), :expires_at
                )
                """),
            {
                "id": obj_id,
                "application_id": application_id,
                "name": data.name,
                "token_hash": token_hash,
                "token_prefix": token[:12],
                "scopes": _json(data.scopes),
                "expires_at": data.expires_at,
            },
        )
        _write_audit(
            uow,
            application_id,
            "create",
            "management_token",
            obj_id,
            {"name": data.name},
        )
        _commit_or_409(uow)
    created = await _get_token(uow, application_id, obj_id)
    return {**created, "token": token}


@router.delete("/{application_id}/tokens/{id}", status_code=204)
async def revoke_token(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE management_token
                SET revoked_at = now(), updated_at = now()
                WHERE application_id = :application_id AND id = :id AND revoked_at IS NULL
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Token not found")
        _write_audit(uow, application_id, "revoke", "management_token", id)
        uow.commit()
    return None


async def _get_subscription(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> SubscriptionPlan:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, description, limited_to_minutes,
                           price_cents, currency, is_active, created_at
                    FROM subscription_plan
                    WHERE application_id = :application_id AND id = :id
                    """),
                {"application_id": application_id, "id": id},
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "Subscription plan not found")
    return _row(row)


@router.get("/{application_id}/subscriptions", status_code=200)
async def list_subscriptions(
    uow: SqlAlchemyUnitOfWork, application_id: UUID
) -> list[SubscriptionPlan]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, description, limited_to_minutes,
                           price_cents, currency, is_active, created_at
                    FROM subscription_plan
                    WHERE application_id = :application_id
                    ORDER BY is_active DESC, created_at DESC
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/subscriptions", status_code=200)
async def create_subscription(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    data: SubscriptionPlanIn,
) -> SubscriptionPlan:
    obj_id = uuid4()
    payload = data.model_dump()
    payload["currency"] = payload["currency"].upper()
    with uow:
        uow.session.execute(
            text("""
                INSERT INTO subscription_plan (
                    id, application_id, name, description, limited_to_minutes,
                    price_cents, currency, is_active
                )
                VALUES (
                    :id, :application_id, :name, :description, :limited_to_minutes,
                    :price_cents, :currency, :is_active
                )
                """),
            {"id": obj_id, "application_id": application_id, **payload},
        )
        _write_audit(
            uow,
            application_id,
            "create",
            "subscription_plan",
            obj_id,
            {"name": data.name},
        )
        _commit_or_409(uow)
    return await _get_subscription(uow, application_id, obj_id)


@router.put("/{application_id}/subscriptions/{id}", status_code=200)
async def update_subscription(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: SubscriptionPlanIn,
) -> SubscriptionPlan:
    payload = data.model_dump()
    payload["currency"] = payload["currency"].upper()
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE subscription_plan
                SET name = :name,
                    description = :description,
                    limited_to_minutes = :limited_to_minutes,
                    price_cents = :price_cents,
                    currency = :currency,
                    is_active = :is_active,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {"id": id, "application_id": application_id, **payload},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Subscription plan not found")
        _write_audit(
            uow, application_id, "update", "subscription_plan", id, {"name": data.name}
        )
        _commit_or_409(uow)
    return await _get_subscription(uow, application_id, id)


@router.delete("/{application_id}/subscriptions/{id}", status_code=204)
async def delete_subscription(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE subscription_plan
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Subscription plan not found")
        _write_audit(uow, application_id, "disable", "subscription_plan", id)
        uow.commit()
    return None


async def _get_channel(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> ChatChannel:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, topic, is_active, created_at
                    FROM chat_channel
                    WHERE application_id = :application_id AND id = :id
                    """),
                {"application_id": application_id, "id": id},
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "Chat channel not found")
    return _row(row)


@router.get("/{application_id}/chat_channels", status_code=200)
async def list_chat_channels(
    uow: SqlAlchemyUnitOfWork, application_id: UUID
) -> list[ChatChannel]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, topic, is_active, created_at
                    FROM chat_channel
                    WHERE application_id = :application_id
                    ORDER BY is_active DESC, created_at DESC
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/chat_channels", status_code=200)
async def create_chat_channel(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    data: ChatChannelIn,
) -> ChatChannel:
    obj_id = uuid4()
    with uow:
        uow.session.execute(
            text("""
                INSERT INTO chat_channel (id, application_id, name, topic, is_active)
                VALUES (:id, :application_id, :name, :topic, :is_active)
                """),
            {"id": obj_id, "application_id": application_id, **data.model_dump()},
        )
        _write_audit(
            uow, application_id, "create", "chat_channel", obj_id, {"name": data.name}
        )
        _commit_or_409(uow)
    return await _get_channel(uow, application_id, obj_id)


@router.put("/{application_id}/chat_channels/{id}", status_code=200)
async def update_chat_channel(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: ChatChannelIn,
) -> ChatChannel:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE chat_channel
                SET name = :name, topic = :topic, is_active = :is_active, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {"id": id, "application_id": application_id, **data.model_dump()},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Chat channel not found")
        _write_audit(
            uow, application_id, "update", "chat_channel", id, {"name": data.name}
        )
        _commit_or_409(uow)
    return await _get_channel(uow, application_id, id)


@router.delete("/{application_id}/chat_channels/{id}", status_code=204)
async def delete_chat_channel(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE chat_channel
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Chat channel not found")
        _write_audit(uow, application_id, "disable", "chat_channel", id)
        uow.commit()
    return None


@router.get("/{application_id}/chat_channels/{channel_id}/messages", status_code=200)
async def list_chat_messages(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    channel_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[ChatMessage]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, channel_id, author_type, author_name, body, created_at
                    FROM chat_message
                    WHERE application_id = :application_id AND channel_id = :channel_id
                    ORDER BY created_at DESC
                    LIMIT :limit
                    """),
                {
                    "application_id": application_id,
                    "channel_id": channel_id,
                    "limit": limit,
                },
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/chat_channels/{channel_id}/messages", status_code=200)
async def create_chat_message(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    channel_id: UUID,
    data: ChatMessageIn,
) -> ChatMessage:
    obj_id = uuid4()
    with uow:
        uow.session.execute(
            text("""
                INSERT INTO chat_message (
                    id, application_id, channel_id, author_type, author_name, body
                )
                VALUES (
                    :id, :application_id, :channel_id, :author_type, :author_name, :body
                )
                """),
            {
                "id": obj_id,
                "application_id": application_id,
                "channel_id": channel_id,
                **data.model_dump(),
            },
        )
        _write_audit(
            uow,
            application_id,
            "create",
            "chat_message",
            obj_id,
            {"channel_id": str(channel_id)},
        )
        _commit_or_409(uow, "Chat channel not found")
        row = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, channel_id, author_type, author_name, body, created_at
                    FROM chat_message
                    WHERE application_id = :application_id AND id = :id
                    """),
                {"application_id": application_id, "id": obj_id},
            )
            .mappings()
            .one()
        )
    return _row(row)


@router.get("/{application_id}/sessions", status_code=200)
async def list_sessions(
    uow: SqlAlchemyUnitOfWork, application_id: UUID
) -> list[ActiveSession]:
    with uow:
        cursor = 0
        sessions: list[dict] = []
        user_ids: set[UUID] = set()
        device_ids: set[UUID] = set()
        while True:
            cursor, keys = uow.redis_client.scan(
                cursor=cursor, match="session:*", count=200
            )
            for key in keys:
                raw = uow.redis_client.get(key)
                if not raw:
                    continue
                try:
                    session = decode_session(raw)
                except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError):
                    continue
                if session.get("application_id") != str(application_id):
                    continue
                sessions.append(session)
                user_ids.add(UUID(session["user_id"]))
                if session.get("device_id"):
                    device_ids.add(UUID(session["device_id"]))
            if cursor == 0:
                break

        users = {}
        if user_ids:
            rows = (
                uow.session.execute(
                    text("""
                        SELECT
                            u.id,
                            u.credentials_type,
                            CASE
                                WHEN u.credentials_type = 'license_code'
                                    THEN 'license-user-' || u.id::text
                                ELSE u.username
                            END AS username,
                            m.active_until,
                            m.is_lifetime,
                            m.frozen_at,
                            m.session_invalid_before
                        FROM "user" u
                        JOIN membership m
                          ON m.application_id = u.application_id
                         AND m.user_id = u.id
                        WHERE u.application_id = :application_id
                          AND u.id = ANY(:user_ids)
                        """),
                    {"application_id": application_id, "user_ids": list(user_ids)},
                )
                .mappings()
                .all()
            )
            users = {str(row["id"]): dict(row) for row in rows}

        devices = {}
        if device_ids:
            rows = (
                uow.session.execute(
                    text("""
                        SELECT id, hardware_id, gpu_hardware_id
                        FROM device
                        WHERE application_id = :application_id AND id = ANY(:device_ids)
                        """),
                    {"application_id": application_id, "device_ids": list(device_ids)},
                )
                .mappings()
                .all()
            )
            devices = {str(row["id"]): dict(row) for row in rows}

    response = []
    for session in sessions:
        user = users.get(session["user_id"], {})
        issued_at = datetime.fromisoformat(session["issued_at"])
        if not user or user.get("frozen_at") is not None:
            continue
        if not user.get("is_lifetime") and (
            user.get("active_until") is None or user["active_until"] < datetime.now(UTC)
        ):
            continue
        if (
            user.get("session_invalid_before") is not None
            and issued_at <= user["session_invalid_before"]
        ):
            continue
        presence = derive_presence(session)
        response.append(
            {
                "session_id": stored_public_session_id(session),
                "application_id": UUID(session["application_id"]),
                "user_id": UUID(session["user_id"]),
                "username": user.get("username"),
                "credential_type": user.get("credentials_type"),
                "issued_at": issued_at,
                "expires_at": datetime.fromisoformat(session["expires_at"]),
                "ip_address": session.get("ip_address"),
                "user_agent": session.get("user_agent"),
                "auth_method": session.get("auth_method"),
                "device_id": (
                    UUID(session["device_id"]) if session.get("device_id") else None
                ),
                "hardware_id": devices.get(session.get("device_id"), {}).get(
                    "hardware_id"
                ),
                "gpu_hardware_id": devices.get(session.get("device_id"), {}).get(
                    "gpu_hardware_id"
                ),
                **presence,
            }
        )
    response.sort(key=lambda item: item["issued_at"], reverse=True)
    return response


@router.delete("/{application_id}/sessions/{session_id}", status_code=204)
async def revoke_session(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, session_id: str
) -> None:
    if len(session_id) != 64 or any(
        character not in "0123456789abcdef" for character in session_id
    ):
        raise HTTPException(404, "Session not found")
    with uow:
        cursor = 0
        matched_token = None
        matched_session = None
        while True:
            cursor, keys = uow.redis_client.scan(
                cursor=cursor, match="session:*", count=200
            )
            for key in keys:
                key_text = key.decode("utf-8") if isinstance(key, bytes) else key
                token = key_text.removeprefix("session:")
                raw = uow.redis_client.get(key)
                if not raw:
                    continue
                try:
                    session = decode_session(raw)
                except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError):
                    continue
                if (
                    session.get("application_id") == str(application_id)
                    and hmac.compare_digest(stored_public_session_id(session), session_id)
                ):
                    matched_token = token
                    matched_session = session
            if cursor == 0:
                break
        if not matched_token or not matched_session:
            raise HTTPException(404, "Session not found")
        uow.redis_client.delete(f"session:{matched_token}")
        uow.redis_client.srem(
            f"user_sessions:{matched_session['user_id']}", matched_token
        )
        _write_audit(
            uow,
            application_id,
            "revoke",
            "session",
            session_id[:12],
            {"user_id": matched_session["user_id"]},
        )
        uow.commit()
    return None


async def _get_webhook(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> Webhook:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, url, event_types, is_active,
                           last_status, last_delivery_at, created_at
                    FROM webhook
                    WHERE application_id = :application_id AND id = :id
                    """),
                {"application_id": application_id, "id": id},
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "Webhook not found")
    return _row(row)


@router.get("/{application_id}/webhooks", status_code=200)
async def list_webhooks(
    uow: SqlAlchemyUnitOfWork, application_id: UUID
) -> list[Webhook]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, name, url, event_types, is_active,
                           last_status, last_delivery_at, created_at
                    FROM webhook
                    WHERE application_id = :application_id
                    ORDER BY is_active DESC, created_at DESC
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/webhooks", status_code=200)
async def create_webhook(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, data: WebhookIn
) -> Webhook:
    obj_id = uuid4()
    secret = _secret_crypto.encrypt(data.secret or secrets.token_urlsafe(32))
    with uow:
        uow.session.execute(
            text("""
                INSERT INTO webhook (
                    id, application_id, name, url, secret, event_types, is_active
                )
                VALUES (
                    :id, :application_id, :name, :url, :secret,
                    CAST(:event_types AS jsonb), :is_active
                )
                """),
            {
                "id": obj_id,
                "application_id": application_id,
                "name": data.name,
                "url": data.url,
                "secret": secret,
                "event_types": _json(data.event_types),
                "is_active": data.is_active,
            },
        )
        _write_audit(
            uow, application_id, "create", "webhook", obj_id, {"name": data.name}
        )
        _commit_or_409(uow)
    return await _get_webhook(uow, application_id, obj_id)


@router.put("/{application_id}/webhooks/{id}", status_code=200)
async def update_webhook(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: WebhookIn,
) -> Webhook:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE webhook
                SET name = :name,
                    url = :url,
                    secret = COALESCE(:secret, secret),
                    event_types = CAST(:event_types AS jsonb),
                    is_active = :is_active,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {
                "id": id,
                "application_id": application_id,
                "name": data.name,
                "url": data.url,
                "secret": _secret_crypto.encrypt(data.secret) if data.secret else None,
                "event_types": _json(data.event_types),
                "is_active": data.is_active,
            },
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Webhook not found")
        _write_audit(uow, application_id, "update", "webhook", id, {"name": data.name})
        _commit_or_409(uow)
    return await _get_webhook(uow, application_id, id)


@router.delete("/{application_id}/webhooks/{id}", status_code=204)
async def delete_webhook(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE webhook
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Webhook not found")
        _write_audit(uow, application_id, "disable", "webhook", id)
        uow.commit()
    return None


@router.get("/{application_id}/logs", status_code=200)
async def list_logs(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    level: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[AppLog]:
    where_level = "AND level = :level" if level else ""
    with uow:
        rows = (
            uow.session.execute(
                text(f"""
                    SELECT id, application_id, level, source, message, context, created_at
                    FROM app_log
                    WHERE application_id = :application_id
                      {where_level}
                    ORDER BY created_at DESC
                    LIMIT :limit
                    """),
                {"application_id": application_id, "level": level, "limit": limit},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/logs", status_code=200)
async def create_log(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, data: AppLogIn
) -> AppLog:
    obj_id = uuid4()
    with uow:
        row = (
            uow.session.execute(
                text("""
                    INSERT INTO app_log (
                        id, application_id, level, source, message, context
                    )
                    VALUES (
                        :id, :application_id, :level, :source, :message,
                        CAST(:context AS jsonb)
                    )
                    RETURNING id, application_id, level, source, message, context, created_at
                    """),
                {
                    "id": obj_id,
                    "application_id": application_id,
                    "level": data.level.lower(),
                    "source": data.source,
                    "message": data.message,
                    "context": _json(data.context),
                },
            )
            .mappings()
            .one()
        )
        _write_audit(
            uow, application_id, "create", "app_log", obj_id, {"level": data.level}
        )
        uow.commit()
    return _row(row)


@router.delete("/{application_id}/logs/{id}", status_code=204)
async def delete_log(uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                DELETE FROM app_log
                WHERE application_id = :application_id AND id = :id
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Log not found")
        _write_audit(uow, application_id, "delete", "app_log", id)
        uow.commit()
    return None


@router.get("/{application_id}/audit_logs", status_code=200)
async def list_audit_logs(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[AuditLog]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, actor_type, actor_id, action, target_type,
                           target_id, metadata, ip_address, created_at
                    FROM audit_log
                    WHERE application_id = :application_id
                    ORDER BY created_at DESC
                    LIMIT :limit
                    """),
                {"application_id": application_id, "limit": limit},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/audit_logs", status_code=200)
async def create_audit_log(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    data: AuditLogIn,
) -> AuditLog:
    obj_id = uuid4()
    with uow:
        row = (
            uow.session.execute(
                text("""
                    INSERT INTO audit_log (
                        id, application_id, actor_type, actor_id, action, target_type,
                        target_id, metadata, ip_address
                    )
                    VALUES (
                        :id, :application_id, :actor_type, :actor_id, :action,
                        :target_type, :target_id, CAST(:metadata AS jsonb), :ip_address
                    )
                    RETURNING id, application_id, actor_type, actor_id, action, target_type,
                              target_id, metadata, ip_address, created_at
                    """),
                {
                    "id": obj_id,
                    "application_id": application_id,
                    "actor_type": data.actor_type,
                    "actor_id": data.actor_id,
                    "action": data.action,
                    "target_type": data.target_type,
                    "target_id": data.target_id,
                    "metadata": _json(data.metadata),
                    "ip_address": data.ip_address,
                },
            )
            .mappings()
            .one()
        )
        uow.commit()
    return _row(row)


async def _get_whitelist_entry(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> WhitelistEntry:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, type, identifier, note, is_active, created_at
                    FROM whitelist_entry
                    WHERE application_id = :application_id AND id = :id
                    """),
                {"application_id": application_id, "id": id},
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "Whitelist entry not found")
    return _row(row)


@router.get("/{application_id}/whitelists", status_code=200)
async def list_whitelists(
    uow: SqlAlchemyUnitOfWork, application_id: UUID
) -> list[WhitelistEntry]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT id, application_id, type, identifier, note, is_active, created_at
                    FROM whitelist_entry
                    WHERE application_id = :application_id
                    ORDER BY is_active DESC, created_at DESC
                    """),
                {"application_id": application_id},
            )
            .mappings()
            .all()
        )
    return [_row(row) for row in rows]


@router.post("/{application_id}/whitelists", status_code=200)
async def create_whitelist_entry(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    data: WhitelistEntryIn,
) -> WhitelistEntry:
    obj_id = uuid4()
    payload = data.model_dump()
    payload["type"] = payload["type"].lower()
    with uow:
        uow.session.execute(
            text("""
                INSERT INTO whitelist_entry (
                    id, application_id, type, identifier, note, is_active
                )
                VALUES (
                    :id, :application_id, :type, :identifier, :note, :is_active
                )
                """),
            {"id": obj_id, "application_id": application_id, **payload},
        )
        _write_audit(
            uow,
            application_id,
            "create",
            "whitelist_entry",
            obj_id,
            {"type": payload["type"]},
        )
        _commit_or_409(uow)
    return await _get_whitelist_entry(uow, application_id, obj_id)


@router.put("/{application_id}/whitelists/{id}", status_code=200)
async def update_whitelist_entry(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: WhitelistEntryIn,
) -> WhitelistEntry:
    payload = data.model_dump()
    payload["type"] = payload["type"].lower()
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE whitelist_entry
                SET type = :type,
                    identifier = :identifier,
                    note = :note,
                    is_active = :is_active,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {"id": id, "application_id": application_id, **payload},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Whitelist entry not found")
        _write_audit(
            uow,
            application_id,
            "update",
            "whitelist_entry",
            id,
            {"type": payload["type"]},
        )
        _commit_or_409(uow)
    return await _get_whitelist_entry(uow, application_id, id)


@router.delete("/{application_id}/whitelists/{id}", status_code=204)
async def delete_whitelist_entry(
    uow: SqlAlchemyUnitOfWork, application_id: UUID, id: UUID
) -> None:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE whitelist_entry
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            {"application_id": application_id, "id": id},
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Whitelist entry not found")
        _write_audit(uow, application_id, "disable", "whitelist_entry", id)
        uow.commit()
    return None
