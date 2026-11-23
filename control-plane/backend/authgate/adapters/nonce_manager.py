from datetime import datetime
from math import ceil
from threading import Lock
from authgate.adapters.cache import AbstractCache


class CacheBasedNonceManager:
    def __init__(self, cache):
        self._cache = cache
        self._lock = Lock()

    def _key(self, nonce):
        return f"nonce:{nonce}"

    def is_nonce_used(self, nonce):
        with self._lock:
            exists, _ = self._cache.get(self._key(nonce))
        return exists

    def store_nonce(self, nonce, expires_at):
        with self._lock:
            ttl_seconds = ceil(
                (expires_at - datetime.now(expires_at.tzinfo)).total_seconds()
            )
            key = self._key(nonce)
            if ttl_seconds <= 0 or self._cache.get(key)[0]:
                return False
            self._cache.set(key, True, ttl_seconds)
        return True


class RedisNonceManager:
    def __init__(self, redis_client):
        self._redis_client = redis_client

    def _key(self, nonce):
        return f"rageauth:nonce:{nonce}"

    def is_nonce_used(self, nonce):
        return bool(self._redis_client.exists(self._key(nonce)))

    def store_nonce(self, nonce, expires_at):
        now = datetime.now(expires_at.tzinfo)
        ttl_seconds = ceil((expires_at - now).total_seconds())
        if ttl_seconds <= 0:
            return False
        return bool(self._redis_client.set(self._key(nonce), "1", ex=ttl_seconds, nx=True))
