from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Callable

import redis
from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.httpsredirect import HTTPSRedirectMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse, Response

from authgate import config
from authgate.monitoring import emit_request_event


class RequestTooLarge(Exception):
    pass


class RequestSizeLimitMiddleware:
    def __init__(self, app: Callable, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or self.max_body_bytes <= 0:
            await self.app(scope, receive, send)
            return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise RequestTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except RequestTooLarge:
            request = Request(scope)
            emit_request_event(
                request,
                event_type="payload_rejected",
                code="request_too_large",
                message="Request body exceeded the configured backend limit.",
                severity="warning",
                metadata={"max_body_bytes": self.max_body_bytes},
            )
            response = JSONResponse(
                {"detail": "Request body too large"},
                status_code=413,
            )
            await response(scope, receive, send)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy",
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
            "magnetometer=(), microphone=(), payment=(), usb=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        if config.FORCE_HTTPS:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=63072000; includeSubDomains; preload",
            )
        return response


@dataclass(frozen=True)
class RateLimitRule:
    name: str
    limit: int


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Callable):
        super().__init__(app)
        self._memory_counts: dict[str, tuple[int, float]] = {}
        self._redis_client: redis.Redis | None = None
        self._redis_failed_until = 0.0

    async def dispatch(self, request: Request, call_next):
        if (
            not config.RATE_LIMITING_ENABLED
            or request.method == "OPTIONS"
            or request.url.path.endswith("/health")
        ):
            return await call_next(request)

        rule = self._rule_for_request(request)
        if rule.limit > 0 and self._is_limited(request, rule):
            emit_request_event(
                request,
                event_type="rate_limited",
                code="rate_limited",
                message="A client exceeded a backend request rate limit.",
                severity="warning",
                metadata={"rule": rule.name, "limit_per_minute": rule.limit},
            )
            return JSONResponse(
                {
                    "detail": "Too many requests. Slow down and try again shortly.",
                    "rate_limit": rule.limit,
                },
                status_code=429,
                headers={"Retry-After": "60"},
            )
        return await call_next(request)

    def _rule_for_request(self, request: Request) -> RateLimitRule:
        path = request.url.path
        method = request.method.upper()
        auth_paths = (
            "/ui/admin/auth/token",
            "/ui/admin/auth/refresh",
            "/reseller/auth/token",
            "/integration/auth/login",
            "/integration/sign_up",
            "/integration/sign_up_with_license_code",
            "/integration/auth/forgot_password",
            "/integration/auth/reset_password",
        )
        if any(
            path.endswith(auth_path) or auth_path in path for auth_path in auth_paths
        ):
            return RateLimitRule("auth", config.RATE_LIMIT_AUTH_PER_MINUTE)
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            return RateLimitRule("write", config.RATE_LIMIT_WRITE_PER_MINUTE)
        return RateLimitRule("general", config.RATE_LIMIT_GENERAL_PER_MINUTE)

    def _is_limited(self, request: Request, rule: RateLimitRule) -> bool:
        ip_address = self._client_ip(request)
        window = int(time.time() // 60)
        key_source = f"{window}:{rule.name}:{ip_address}"
        key = "rageauth:rate:" + hashlib.sha256(key_source.encode()).hexdigest()

        redis_client = self._get_redis()
        if redis_client:
            try:
                count = redis_client.incr(key)
                if count == 1:
                    redis_client.expire(key, 90)
                return int(count) > rule.limit
            except redis.RedisError:
                self._redis_failed_until = time.time() + 30

        expires_at = (window + 1) * 60 + 30
        count, current_expires_at = self._memory_counts.get(key, (0, expires_at))
        if current_expires_at <= time.time():
            count = 0
            current_expires_at = expires_at
        count += 1
        self._memory_counts[key] = (count, current_expires_at)
        self._cleanup_memory_counts()
        return count > rule.limit

    def _get_redis(self) -> redis.Redis | None:
        if time.time() < self._redis_failed_until:
            return None
        if self._redis_client is None:
            self._redis_client = redis.from_url(
                config.RATE_LIMIT_REDIS_URL,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
        return self._redis_client

    def _client_ip(self, request: Request) -> str:
        if config.TRUST_PROXY_HEADERS:
            forwarded_for = request.headers.get("x-forwarded-for")
            if forwarded_for:
                return forwarded_for.split(",", 1)[0].strip()
            real_ip = request.headers.get("x-real-ip")
            if real_ip:
                return real_ip.strip()
        if request.client:
            return request.client.host
        return "unknown"

    def _cleanup_memory_counts(self):
        now = time.time()
        expired_keys = [
            key
            for key, (_, expires_at) in self._memory_counts.items()
            if expires_at <= now
        ]
        for key in expired_keys[:1000]:
            self._memory_counts.pop(key, None)


def install_security_middleware(app: FastAPI):
    if config.TRUSTED_HOSTS:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.TRUSTED_HOSTS)
    if config.FORCE_HTTPS:
        app.add_middleware(HTTPSRedirectMiddleware)
    app.add_middleware(
        RequestSizeLimitMiddleware,
        max_body_bytes=config.MAX_REQUEST_BODY_BYTES,
    )
    app.add_middleware(RateLimitMiddleware)
    if config.SECURITY_HEADERS_ENABLED:
        app.add_middleware(SecurityHeadersMiddleware)
