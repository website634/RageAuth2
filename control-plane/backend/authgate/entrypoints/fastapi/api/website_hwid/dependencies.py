import hashlib
import hmac
import re
import time
from dataclasses import dataclass
from typing import Annotated

import redis
from fastapi import Depends, HTTPException, Request

from authgate import config
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork

TOKEN_PATTERN = re.compile(r"^rwh_[A-Za-z0-9_-]{43}$")


@dataclass(frozen=True)
class WebsiteHwidActor:
    fingerprint: str


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="Invalid website HWID reset API credential",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def _authenticate_website_hwid_request(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
) -> WebsiteHwidActor:
    if not config.WEBSITE_HWID_RESET_ENABLED:
        raise HTTPException(status_code=404, detail="Not found")

    authorization = (request.headers.get("authorization") or "").strip()
    scheme, separator, token = authorization.partition(" ")
    if (
        not separator
        or scheme.lower() != "bearer"
        or not TOKEN_PATTERN.fullmatch(token)
    ):
        raise _unauthorized()

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expected_hash = config.WEBSITE_HWID_RESET_API_KEY_SHA256
    if len(expected_hash) != 64 or not hmac.compare_digest(token_hash, expected_hash):
        raise _unauthorized()

    window = int(time.time() // 60)
    rate_key = f"rageauth:website-hwid-reset:rate:{token_hash}:{window}"
    try:
        pipeline = uow.redis_client.pipeline(transaction=True)
        pipeline.incr(rate_key)
        pipeline.expire(rate_key, 90)
        count, _ = pipeline.execute()
    except redis.RedisError as error:
        raise HTTPException(
            status_code=503,
            detail="Website HWID reset replay protection is unavailable",
        ) from error

    if int(count) > config.WEBSITE_HWID_RESET_RATE_LIMIT_PER_MINUTE:
        raise HTTPException(
            status_code=429,
            detail="Website HWID reset API rate limit reached",
            headers={"Retry-After": "60"},
        )

    actor = WebsiteHwidActor(fingerprint=token_hash[:16])
    request.state.website_hwid_actor = actor
    return actor


def _website_hwid_actor(request: Request) -> WebsiteHwidActor:
    actor = getattr(request.state, "website_hwid_actor", None)
    if not actor:
        raise _unauthorized()
    return actor


AuthenticateWebsiteHwidRequest = Depends(_authenticate_website_hwid_request)
AuthenticatedWebsiteHwidActor = Annotated[
    WebsiteHwidActor, Depends(_website_hwid_actor)
]
