from passlib.context import CryptContext
from authgate.service_layer import interfaces


class PasslibHasher(interfaces.PasswordHasher):
    def __init__(self):
        self.context = CryptContext(schemes=["bcrypt"], deprecated="auto")

    def get_password_hash(self, password):
        return self.context.hash(password)

    def check_password(self, input_plain, password_hash):
        return self.context.verify(input_plain, password_hash)
