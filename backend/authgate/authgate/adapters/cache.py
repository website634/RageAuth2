import abc
import time


class AbstractCache(abc.ABC):
    @abc.abstractmethod
    def get(self, key):
        raise NotImplementedError

    @abc.abstractmethod
    def set(self, key, value, ttl):
        raise NotImplementedError


class DictCache(AbstractCache):
    def __init__(self):
        self._cache = dict()

    def get(self, key):
        expired_keys = [
            k
            for (k, v) in self._cache.items()
            if v["expires_at"] is not None and v["expires_at"] <= time.time()
        ]
        for k in expired_keys:
            del self._cache[k]
        if key in self._cache:
            return True, self._cache[key]["value"]
        else:
            return False, None

    def set(self, key, value, ttl):
        expires_at = None
        if ttl:
            expires_at = time.time() + ttl
        self._cache[key] = {"value": value, "expires_at": expires_at}
