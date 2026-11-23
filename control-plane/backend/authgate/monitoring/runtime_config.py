from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import redis

from authgate import config
from authgate.adapters.secret_crypto import SecretCrypto

logger = logging.getLogger(__name__)

RUNTIME_WEBHOOK_KEY = "rageauth:monitoring:discord-webhook:v1"
RUNTIME_WEBHOOK_TEST_RATE_KEY = "rageauth:monitoring:discord-webhook-test:v1"
_MASKED_WEBHOOK_URL = "https://discord.com/api/webhooks/********/********"


class RuntimeWebhookConfigurationError(ValueError):
    pass


class RuntimeWebhookStoreUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class RuntimeWebhookStatus:
    configured: bool
    enabled: bool
    source: str
    masked_url: str | None
    updated_at: str | None


def validate_discord_webhook_url(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 2048:
        raise RuntimeWebhookConfigurationError(
            "Enter a valid Discord HTTPS webhook URL"
        )
    try:
        parsed = urllib.parse.urlparse(value)
    except ValueError as exc:
        raise RuntimeWebhookConfigurationError(
            "Enter a valid Discord HTTPS webhook URL"
        ) from exc
    hostname = (parsed.hostname or "").lower().rstrip(".")
    trusted_host = hostname in {"discord.com", "discordapp.com"} or hostname.endswith(
        (".discord.com", ".discordapp.com")
    )
    if (
        parsed.scheme != "https"
        or not trusted_host
        or not re.fullmatch(r"/api/webhooks/\d+/[A-Za-z0-9._-]+/?", parsed.path)
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeWebhookConfigurationError(
            "Enter a valid Discord HTTPS webhook URL"
        )
    return value


class RuntimeWebhookStore:
    def __init__(
        self,
        redis_client: Any,
        encryption_key_b64: str,
        fallback_url: str = "",
    ) -> None:
        self.redis = redis_client
        self.crypto = SecretCrypto(encryption_key_b64)
        self.fallback_url = (
            validate_discord_webhook_url(fallback_url) if fallback_url else ""
        )

    @classmethod
    def from_config(cls) -> RuntimeWebhookStore:
        if not (
            config.LOG_MONITOR_CONFIG_REDIS_URL
            and config.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64
        ):
            raise RuntimeWebhookStoreUnavailable(
                "Runtime monitoring configuration is not enabled"
            )
        client = redis.Redis.from_url(
            config.LOG_MONITOR_CONFIG_REDIS_URL,
            decode_responses=False,
            socket_connect_timeout=2,
            socket_timeout=2,
            health_check_interval=30,
        )
        return cls(
            client,
            config.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64,
            config.LOG_MONITOR_DISCORD_WEBHOOK_URL,
        )

    def resolve_url(self) -> str:
        record = self._read_record()
        if record is None:
            return self.fallback_url
        return self._url_from_record(record)

    def status(self) -> RuntimeWebhookStatus:
        record = self._read_record()
        if record is None:
            configured = bool(self.fallback_url)
            return RuntimeWebhookStatus(
                configured=configured,
                enabled=configured,
                source="environment" if configured else "none",
                masked_url=_MASKED_WEBHOOK_URL if configured else None,
                updated_at=None,
            )
        url = self._url_from_record(record)
        return RuntimeWebhookStatus(
            configured=bool(url),
            enabled=bool(url),
            source="dashboard",
            masked_url=_MASKED_WEBHOOK_URL if url else None,
            updated_at=record.get("updated_at"),
        )

    def set_url(self, webhook_url: str) -> RuntimeWebhookStatus:
        validated = validate_discord_webhook_url(webhook_url)
        record = {
            "version": 1,
            "enabled": True,
            "ciphertext": self.crypto.encrypt(validated),
            "updated_at": datetime.now(UTC).isoformat(),
        }
        self._write_record(record)
        return self.status()

    def disable(self) -> RuntimeWebhookStatus:
        record = {
            "version": 1,
            "enabled": False,
            "ciphertext": None,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        self._write_record(record)
        return self.status()

    def consume_test_rate_limit(self, limit: int) -> tuple[bool, int]:
        script = """
        local count = redis.call('INCR', KEYS[1])
        if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
        local ttl = redis.call('TTL', KEYS[1])
        return {count, ttl}
        """
        try:
            count, ttl = self.redis.eval(script, 1, RUNTIME_WEBHOOK_TEST_RATE_KEY, 60)
        except redis.RedisError as exc:
            raise RuntimeWebhookStoreUnavailable(
                "Monitoring configuration storage is unavailable"
            ) from exc
        return int(count) <= limit, max(1, int(ttl))

    def _read_record(self) -> dict[str, Any] | None:
        try:
            raw = self.redis.get(RUNTIME_WEBHOOK_KEY)
        except redis.RedisError as exc:
            raise RuntimeWebhookStoreUnavailable(
                "Monitoring configuration storage is unavailable"
            ) from exc
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        try:
            record = json.loads(raw)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeWebhookConfigurationError(
                "Stored monitoring configuration is invalid"
            ) from exc
        if not isinstance(record, dict) or record.get("version") != 1:
            raise RuntimeWebhookConfigurationError(
                "Stored monitoring configuration is invalid"
            )
        return record

    def _url_from_record(self, record: dict[str, Any]) -> str:
        if record.get("enabled") is not True:
            return ""
        ciphertext = record.get("ciphertext")
        if not isinstance(ciphertext, str) or not ciphertext.startswith("enc:v1:"):
            raise RuntimeWebhookConfigurationError(
                "Stored monitoring configuration is invalid"
            )
        try:
            plaintext = self.crypto.decrypt(ciphertext)
        except Exception as exc:
            raise RuntimeWebhookConfigurationError(
                "Stored monitoring configuration cannot be decrypted"
            ) from exc
        return validate_discord_webhook_url(plaintext)

    def _write_record(self, record: dict[str, Any]) -> None:
        serialized = json.dumps(record, separators=(",", ":"), sort_keys=True)
        try:
            self.redis.set(RUNTIME_WEBHOOK_KEY, serialized)
        except redis.RedisError as exc:
            raise RuntimeWebhookStoreUnavailable(
                "Monitoring configuration storage is unavailable"
            ) from exc


class CachedRuntimeWebhookResolver:
    def __init__(self, store: RuntimeWebhookStore, refresh_seconds: float) -> None:
        self.store = store
        self.refresh_seconds = refresh_seconds
        self._cached_url = store.fallback_url
        self._next_refresh_at = 0.0
        self._last_warning_at = 0.0
        self._lock = threading.Lock()

    def __call__(self) -> str:
        now = time.monotonic()
        if now < self._next_refresh_at:
            return self._cached_url
        with self._lock:
            now = time.monotonic()
            if now < self._next_refresh_at:
                return self._cached_url
            self._next_refresh_at = now + self.refresh_seconds
            try:
                self._cached_url = self.store.resolve_url()
            except (RuntimeWebhookConfigurationError, RuntimeWebhookStoreUnavailable):
                if now - self._last_warning_at >= 60:
                    logger.warning(
                        "Runtime Discord monitor configuration refresh failed; "
                        "retaining the previous safe value"
                    )
                    self._last_warning_at = now
            return self._cached_url


_store: RuntimeWebhookStore | None = None
_resolver: CachedRuntimeWebhookResolver | None = None
# Resolver initialization calls the store initializer while holding this lock.
# It must therefore be re-entrant or the first monitored request will deadlock.
_singleton_lock = threading.RLock()


def get_runtime_webhook_store() -> RuntimeWebhookStore:
    global _store
    if _store is None:
        with _singleton_lock:
            if _store is None:
                _store = RuntimeWebhookStore.from_config()
    return _store


def get_runtime_webhook_resolver() -> CachedRuntimeWebhookResolver | None:
    global _resolver
    if not (
        config.LOG_MONITOR_CONFIG_REDIS_URL
        and config.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64
    ):
        return None
    if _resolver is None:
        with _singleton_lock:
            if _resolver is None:
                _resolver = CachedRuntimeWebhookResolver(
                    get_runtime_webhook_store(),
                    config.LOG_MONITOR_CONFIG_REFRESH_SECONDS,
                )
    return _resolver
