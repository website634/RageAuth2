import base64
import os

try:
    import dotenv

    dotenv.load_dotenv()
except ModuleNotFoundError:
    pass
PROJECT_NAME = os.environ.get("PROJECT_NAME") or "RageAuth"
API_PREFIX = os.environ.get("API_PREFIX") or "/api"
DATABASE_URI = (
    os.environ.get("DATABASE_URI")
    or "postgresql+psycopg://postgres:postgres@localhost/authgate-prod"
)
DATABASE_ECHO = os.environ.get("DATABASE_ECHO", "false").lower() == "true"
TEST_DATABASE_URI = (
    os.environ.get("TEST_DATABASE_URI")
    or "postgresql+psycopg://postgres:postgres@localhost/authgate-test"
)
TEST_DATABASE_ECHO = os.environ.get("TEST_DATABASE_ECHO", "false").lower() == "true"
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME") or "admin"
DEFAULT_ADMIN_PASSWORD_HASH = (
    "$2b$12$fuK/0b65syX.U3Y4qS3HcuVq1l4KF62oSsnc6cEp4bT3e3Ti6/QZC"
)
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or DEFAULT_ADMIN_PASSWORD_HASH
SECRET_KEY = os.environ.get("SECRET_KEY") or "secret"
LOCAL_FILE_STORAGE_PATH = os.environ.get("LOCAL_FILE_STORAGE_PATH") or "./storage"
FILE_CRYPTO_MASTER_KEY_B64 = os.environ.get(
    "FILE_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-file-encryption-key-32bytes!").decode("utf-8")
REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64 = os.environ.get(
    "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-request-signing-key-32bytes!").decode("utf-8")
RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64 = os.environ.get(
    "RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-response-signing-key-32bytes").decode("utf-8")
REDIS_URL = os.environ.get("REDIS_URL") or "redis://localhost:6379/0"
EVENT_QUEUE_REDIS_URL = (
    os.environ.get("EVENT_QUEUE_REDIS_URL") or "redis://localhost:6379/1"
)
TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL") or "redis://localhost:6379/2"
SESSION_EXPIRY_SECONDS = int(os.environ.get("SESSION_EXPIRY_SECONDS", "300"))
