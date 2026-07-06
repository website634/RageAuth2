import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ENCRYPTED_SECRET_PREFIX = "enc:v1:"


class SecretCrypto:
    def __init__(self, master_key_b64: str):
        self.master_key = base64.b64decode(master_key_b64)
        if len(self.master_key) != 32:
            raise ValueError("Secret master key must be exactly 32 bytes")

    def encrypt(self, plaintext: str) -> str:
        iv = os.urandom(12)
        encrypted = AESGCM(self.master_key).encrypt(iv, plaintext.encode("utf-8"), None)
        return ENCRYPTED_SECRET_PREFIX + base64.b64encode(iv + encrypted).decode("ascii")

    def decrypt(self, value: str) -> str:
        if not is_encrypted_secret(value):
            return value
        raw = base64.b64decode(value.removeprefix(ENCRYPTED_SECRET_PREFIX))
        iv = raw[:12]
        encrypted = raw[12:]
        return AESGCM(self.master_key).decrypt(iv, encrypted, None).decode("utf-8")


def is_encrypted_secret(value: str | None) -> bool:
    return bool(value and value.startswith(ENCRYPTED_SECRET_PREFIX))
