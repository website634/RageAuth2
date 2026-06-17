import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from authgate.domain.protection import interfaces


class CryptographyFileCrypto(interfaces.FileCrypto):
    def encrypt_file(self, file_bytes, key):
        iv = os.urandom(12)
        aesgcm = AESGCM(key)
        encrypted_data = aesgcm.encrypt(iv, file_bytes, None)
        return iv + encrypted_data

    def decrypt_file(self, encrypted_bytes, key):
        iv = encrypted_bytes[:12]
        ciphertext = encrypted_bytes[12:]
        aesgcm = AESGCM(key)
        decrypted_data = aesgcm.decrypt(iv, ciphertext, None)
        return decrypted_data
