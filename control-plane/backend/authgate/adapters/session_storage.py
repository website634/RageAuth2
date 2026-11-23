import base64
import hmac
import os
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from authgate import config


def public_session_id(token: str) -> str:
    key = hmac.digest(config.SECRET_KEY.encode(), b"rageauth/public-session-id/v1", "sha256")
    return hmac.digest(key, token.encode(), "sha256").hex()


@lru_cache(maxsize=4)
def _keys(encoded: str) -> tuple[bytes, bytes]:
    key = base64.b64decode(encoded, validate=True)
    if len(key) != 32 or base64.b64encode(key).decode("ascii") != encoded:
        raise ValueError("CORE_REDIS_SESSION_KEY_B64 must be a canonical 32-byte base64 key")
    return (
        hmac.digest(key, b"rageauth/core-session/index/v1", "sha256"),
        hmac.digest(key, b"rageauth/core-session/encryption/v1", "sha256"),
    )


def storage_id(token: str) -> str:
    encoded = config.CORE_REDIS_SESSION_KEY_B64
    if not encoded:
        return token
    index_key, _ = _keys(encoded)
    return "h1:" + hmac.digest(index_key, token.encode(), "sha256").hex()


def token_fields(token: str) -> dict[str, str]:
    encoded = config.CORE_REDIS_SESSION_KEY_B64
    if not encoded:
        return {"session_token": token}
    _, encryption_key = _keys(encoded)
    identity = storage_id(token).encode("ascii")
    nonce = os.urandom(12)
    ciphertext = AESGCM(encryption_key).encrypt(nonce, token.encode(), identity)
    return {
        "sealed_session_token": base64.b64encode(nonce + ciphertext).decode("ascii"),
        "public_session_id": public_session_id(token),
    }


def read_token(data: dict, identity: str) -> str:
    if "sealed_session_token" not in data:
        if identity.startswith("h1:") or data["session_token"] != identity:
            raise ValueError("Session token storage identity is invalid")
        return identity
    encoded = config.CORE_REDIS_SESSION_KEY_B64
    if not encoded:
        raise ValueError("Protected session store key is unavailable")
    _, encryption_key = _keys(encoded)
    blob = base64.b64decode(data["sealed_session_token"], validate=True)
    try:
        raw = AESGCM(encryption_key).decrypt(blob[:12], blob[12:], identity.encode()).decode()
    except InvalidTag as error:
        raise ValueError("Protected session token failed verification") from error
    if not hmac.compare_digest(storage_id(raw), identity):
        raise ValueError("Session token storage identity is invalid")
    return raw
