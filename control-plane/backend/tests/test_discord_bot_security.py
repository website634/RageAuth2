import time

import fakeredis
import pytest
from fastapi import HTTPException
from starlette.requests import Request

from authgate import config
from authgate.entrypoints.fastapi.api.discord_bot.security import (
    sign_request,
    verify_discord_bot_request,
)
from authgate.entrypoints.fastapi.api.discord_bot.session_store import (
    DiscordBotSessionStore,
)


class FakeUnitOfWork:
    def __init__(self, redis_client):
        self.redis_client = redis_client


def test_challenge_is_single_use_and_session_is_scoped(monkeypatch):
    monkeypatch.setattr(config, "DISCORD_BOT_CHALLENGE_TTL_SECONDS", 300)
    monkeypatch.setattr(config, "DISCORD_BOT_SESSION_TTL_SECONDS", 3600)
    redis_client = fakeredis.FakeRedis()
    store = DiscordBotSessionStore(redis_client)

    token, created = store.create_challenge(
        "123456789012345678",
        "234567890123456789",
        "rage-admin",
    )
    assert store.get_challenge(token) == created
    assert store.consume_challenge(token) == created
    assert store.consume_challenge(token) is None

    session = store.authorize(created, "6a42c28d-bd72-4fe7-a111-4b083dc2d321")
    assert store.get_session(created.discord_user_id, created.guild_id) == session
    assert store.get_session(created.discord_user_id, "345678901234567890") is None

    selected = store.select_application(
        created.discord_user_id,
        created.guild_id,
        "5f9ebc81-d32a-44c8-9cc9-824b274a3dc9",
    )
    assert selected is not None
    assert selected.selected_application_id == "5f9ebc81-d32a-44c8-9cc9-824b274a3dc9"
    assert store.revoke(created.discord_user_id, created.guild_id)
    assert store.get_session(created.discord_user_id, created.guild_id) is None


@pytest.mark.asyncio
async def test_signed_request_is_accepted_once(monkeypatch):
    monkeypatch.setattr(config, "DISCORD_BOT_ENABLED", True)
    monkeypatch.setattr(config, "DISCORD_BOT_SERVICE_TOKEN", "t" * 32)
    monkeypatch.setattr(config, "DISCORD_BOT_SIGNING_KEY", "s" * 32)
    monkeypatch.setattr(config, "DISCORD_BOT_SIGNATURE_WINDOW_SECONDS", 30)
    monkeypatch.setattr(config, "DISCORD_BOT_RATE_LIMIT_PER_MINUTE", 100)

    body = b'{"code":"rage-test"}'
    assert (
        sign_request(
            config.DISCORD_BOT_SIGNING_KEY,
            "1783700000",
            "abcdefghijklmnopqrstuvwxyz123456",
            "POST",
            "/bot/licenses/info",
            body,
        )
        == "6543528efef82aae1b41ac51989a6e56168caab532e38f13942c18981e23ed7e"
    )
    timestamp = str(int(time.time()))
    nonce = "abcdefghijklmnopqrstuvwxyz123456"
    signature = sign_request(
        config.DISCORD_BOT_SIGNING_KEY,
        timestamp,
        nonce,
        "POST",
        "/bot/licenses/info",
        body,
    )
    headers = {
        "authorization": f"Bearer {config.DISCORD_BOT_SERVICE_TOKEN}",
        "content-type": "application/json",
        "x-rageauth-timestamp": timestamp,
        "x-rageauth-nonce": nonce,
        "x-rageauth-signature": signature,
    }
    uow = FakeUnitOfWork(fakeredis.FakeRedis())

    await verify_discord_bot_request(_request(body, headers), uow)
    with pytest.raises(HTTPException) as replay:
        await verify_discord_bot_request(_request(body, headers), uow)
    assert replay.value.status_code == 409


@pytest.mark.asyncio
async def test_signed_request_rejects_body_tampering(monkeypatch):
    monkeypatch.setattr(config, "DISCORD_BOT_ENABLED", True)
    monkeypatch.setattr(config, "DISCORD_BOT_SERVICE_TOKEN", "t" * 32)
    monkeypatch.setattr(config, "DISCORD_BOT_SIGNING_KEY", "s" * 32)
    monkeypatch.setattr(config, "DISCORD_BOT_SIGNATURE_WINDOW_SECONDS", 30)
    monkeypatch.setattr(config, "DISCORD_BOT_RATE_LIMIT_PER_MINUTE", 100)

    original = b'{"code":"rage-test"}'
    timestamp = str(int(time.time()))
    nonce = "abcdefghijklmnopqrstuvwxyz123456"
    headers = {
        "authorization": f"Bearer {config.DISCORD_BOT_SERVICE_TOKEN}",
        "content-type": "application/json",
        "x-rageauth-timestamp": timestamp,
        "x-rageauth-nonce": nonce,
        "x-rageauth-signature": sign_request(
            config.DISCORD_BOT_SIGNING_KEY,
            timestamp,
            nonce,
            "POST",
            "/bot/licenses/info",
            original,
        ),
    }

    with pytest.raises(HTTPException) as tampered:
        await verify_discord_bot_request(
            _request(b'{"code":"different"}', headers),
            FakeUnitOfWork(fakeredis.FakeRedis()),
        )
    assert tampered.value.status_code == 401


def _request(body: bytes, headers: dict[str, str]) -> Request:
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/bot/licenses/info",
            "raw_path": b"/bot/licenses/info",
            "query_string": b"",
            "headers": [
                (name.encode("latin-1"), value.encode("latin-1"))
                for name, value in headers.items()
            ],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        },
        receive,
    )
