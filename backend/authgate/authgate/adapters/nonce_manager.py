from datetime import datetime
from authgate.adapters.cache import AbstractCache


class CacheBasedNonceManager:
    def __init__(self, cache):
        self._cache = cache

    def is_nonce_used(self, nonce):
        exists, _ = self._cache.get(f"nonce:{nonce}")
        return exists

    def store_nonce(self, nonce, expires_at):
        now = datetime.now(expires_at.tzinfo)
        ttl_seconds = int((expires_at - now).total_seconds())
        if ttl_seconds > 0:
            self._cache.set(f"nonce:{nonce}", True, ttl_seconds)
