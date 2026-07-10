from __future__ import annotations

import hashlib
import hmac
import re
import time

from fastapi import HTTPException, Request

from authgate import config
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork


_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{24,128}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_request(
    timestamp: str,
    nonce: str,
    method: str,
    path: str,
    body: bytes,
) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return "\n".join(
        (timestamp, nonce, method.upper(), path, body_hash)
    ).encode("utf-8")


def sign_request(
    signing_key: str,
    timestamp: str,
    nonce: str,
    method: str,
    path: str,
    body: bytes,
) -> str:
    return hmac.new(
        signing_key.encode("utf-8"),
        canonical_request(timestamp, nonce, method, path, body),
        hashlib.sha256,
    ).hexdigest()


async def verify_discord_bot_request(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
) -> None:
    if not config.DISCORD_BOT_ENABLED:
        raise HTTPException(503, "Discord bot integration is disabled")

    authorization = request.headers.get("authorization", "")
    expected_authorization = f"Bearer {config.DISCORD_BOT_SERVICE_TOKEN}"
    if not hmac.compare_digest(authorization, expected_authorization):
        raise HTTPException(401, "Invalid Discord bot request")

    timestamp = request.headers.get("x-rageauth-timestamp", "")
    nonce = request.headers.get("x-rageauth-nonce", "")
    signature = request.headers.get("x-rageauth-signature", "")
    if not _NONCE_RE.fullmatch(nonce) or not _SIGNATURE_RE.fullmatch(signature):
        raise HTTPException(401, "Invalid Discord bot request")

    try:
        timestamp_value = int(timestamp)
    except ValueError:
        raise HTTPException(401, "Invalid Discord bot request")
    if abs(int(time.time()) - timestamp_value) > config.DISCORD_BOT_SIGNATURE_WINDOW_SECONDS:
        raise HTTPException(401, "Expired Discord bot request")

    body = await request.body()
    expected_signature = sign_request(
        config.DISCORD_BOT_SIGNING_KEY,
        timestamp,
        nonce,
        request.method,
        request.url.path,
        body,
    )
    if not hmac.compare_digest(signature, expected_signature):
        raise HTTPException(401, "Invalid Discord bot request")

    nonce_digest = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
    nonce_key = f"rageauth:discord-bot:v1:nonce:{nonce_digest}"
    if not uow.redis_client.set(
        nonce_key,
        "1",
        nx=True,
        ex=config.DISCORD_BOT_SIGNATURE_WINDOW_SECONDS * 2,
    ):
        raise HTTPException(409, "Replayed Discord bot request")

    minute = int(time.time()) // 60
    rate_key = f"rageauth:discord-bot:v1:rate:{minute}"
    count = uow.redis_client.incr(rate_key)
    if count == 1:
        uow.redis_client.expire(rate_key, 120)
    if count > config.DISCORD_BOT_RATE_LIMIT_PER_MINUTE:
        raise HTTPException(429, "Discord bot request rate exceeded")
