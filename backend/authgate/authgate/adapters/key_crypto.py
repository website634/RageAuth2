import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptographyKeyCrypto:
    def __init__(self, master_key_b64):
        self.master_key = base64.b64decode(master_key_b64)
        if len(self.master_key) != 32:
            raise ValueError("Master key must be exactly 32 bytes")

    def encrypt_key_bytes(self, plaintext_key):
        iv = os.urandom(12)
        aesgcm = AESGCM(self.master_key)
        encrypted_data = aesgcm.encrypt(iv, plaintext_key, None)
        encrypted_with_iv = iv + encrypted_data
        return encrypted_with_iv

    def decrypt_key_bytes(self, encrypted_key):
        iv = encrypted_key[:12]
        encrypted_data = encrypted_key[12:]
        aesgcm = AESGCM(self.master_key)
        decrypted_data = aesgcm.decrypt(iv, encrypted_data, None)
        return decrypted_data
