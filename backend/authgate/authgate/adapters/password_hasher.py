from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher

from authgate.service_layer import interfaces


class PasslibHasher(interfaces.PasswordHasher):
    def __init__(self):
        # New credentials use Argon2id; Bcrypt remains available for existing hashes.
        self.context = PasswordHash((Argon2Hasher(), BcryptHasher()))

    def get_password_hash(self, password: str) -> str:
        return self.context.hash(password)

    def check_password(self, input_plain: str, password_hash: str) -> bool:
        try:
            return self.context.verify(input_plain, password_hash)
        except (UnknownHashError, TypeError, ValueError):
            return False
