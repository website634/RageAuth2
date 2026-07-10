import base64
import os

try:
    import dotenv

    dotenv.load_dotenv()
except ModuleNotFoundError:
    pass
PROJECT_NAME = os.environ.get("PROJECT_NAME") or "RageAuth"
API_PREFIX = os.environ.get("API_PREFIX") or "/api"
ENVIRONMENT = os.environ.get("ENVIRONMENT", "development").lower()
DATABASE_URI = (
    os.environ.get("DATABASE_URI")
    or "postgresql+psycopg://postgres:postgres@localhost/authgate-prod?connect_timeout=5"
)
DATABASE_ECHO = os.environ.get("DATABASE_ECHO", "false").lower() == "true"
TEST_DATABASE_URI = (
    os.environ.get("TEST_DATABASE_URI")
    or "postgresql+psycopg://postgres:postgres@localhost/authgate-test?connect_timeout=5"
)
TEST_DATABASE_ECHO = os.environ.get("TEST_DATABASE_ECHO", "false").lower() == "true"
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME") or "admin"
DEFAULT_ADMIN_PASSWORD_HASH = (
    "$2b$12$fuK/0b65syX.U3Y4qS3HcuVq1l4KF62oSsnc6cEp4bT3e3Ti6/QZC"
)
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or DEFAULT_ADMIN_PASSWORD_HASH
SECRET_KEY = os.environ.get("SECRET_KEY") or "secret"
SECRET_CRYPTO_MASTER_KEY_B64 = os.environ.get(
    "SECRET_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-secret-crypto-key-32-bytes!!").decode("utf-8")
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
SESSION_PRESENCE_TIMEOUT_SECONDS = int(
    os.environ.get("SESSION_PRESENCE_TIMEOUT_SECONDS", "75")
)

CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get("CORS_ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]
TRUSTED_HOSTS = [
    host.strip()
    for host in os.environ.get("TRUSTED_HOSTS", "*").split(",")
    if host.strip()
]
TRUST_PROXY_HEADERS = os.environ.get("TRUST_PROXY_HEADERS", "false").lower() == "true"
FORCE_HTTPS = os.environ.get("FORCE_HTTPS", "false").lower() == "true"
SECURITY_HEADERS_ENABLED = (
    os.environ.get("SECURITY_HEADERS_ENABLED", "true").lower() == "true"
)
RATE_LIMITING_ENABLED = os.environ.get("RATE_LIMITING_ENABLED", "true").lower() == "true"
RATE_LIMIT_REDIS_URL = os.environ.get("RATE_LIMIT_REDIS_URL") or REDIS_URL
RATE_LIMIT_GENERAL_PER_MINUTE = int(os.environ.get("RATE_LIMIT_GENERAL_PER_MINUTE", "600"))
RATE_LIMIT_AUTH_PER_MINUTE = int(os.environ.get("RATE_LIMIT_AUTH_PER_MINUTE", "20"))
RATE_LIMIT_WRITE_PER_MINUTE = int(os.environ.get("RATE_LIMIT_WRITE_PER_MINUTE", "120"))
MAX_REQUEST_BODY_BYTES = int(os.environ.get("MAX_REQUEST_BODY_BYTES", str(50 * 1024 * 1024)))
REQUIRE_STRONG_SECRETS = (
    os.environ.get("REQUIRE_STRONG_SECRETS", "false").lower() == "true"
)
WEBHOOK_ALLOW_PRIVATE_URLS = (
    os.environ.get("WEBHOOK_ALLOW_PRIVATE_URLS", "false").lower() == "true"
)
WEBHOOK_REQUIRE_HTTPS = (
    os.environ.get(
        "WEBHOOK_REQUIRE_HTTPS", "true" if ENVIRONMENT == "production" else "false"
    ).lower()
    == "true"
)
ALLOW_PASSWORD_RESET_TOKEN_RESPONSE = (
    os.environ.get("ALLOW_PASSWORD_RESET_TOKEN_RESPONSE", "false").lower()
    == "true"
)

_DEFAULT_SECRET_VALUES = {
    "secret",
    base64.b64encode(b"dev-secret-crypto-key-32-bytes!!").decode("utf-8"),
    base64.b64encode(b"dev-file-encryption-key-32bytes!").decode("utf-8"),
    base64.b64encode(b"dev-request-signing-key-32bytes!").decode("utf-8"),
    base64.b64encode(b"dev-response-signing-key-32bytes").decode("utf-8"),
}


def validate_security_config():
    if ENVIRONMENT != "production" and not REQUIRE_STRONG_SECRETS:
        return

    weak_settings = []
    for name, value in [
        ("ADMIN_PASSWORD", ADMIN_PASSWORD),
        ("SECRET_KEY", SECRET_KEY),
        ("SECRET_CRYPTO_MASTER_KEY_B64", SECRET_CRYPTO_MASTER_KEY_B64),
        ("FILE_CRYPTO_MASTER_KEY_B64", FILE_CRYPTO_MASTER_KEY_B64),
        (
            "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
            REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64,
        ),
        (
            "RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
            RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64,
        ),
    ]:
        if value in _DEFAULT_SECRET_VALUES or value == DEFAULT_ADMIN_PASSWORD_HASH:
            weak_settings.append(name)

    if weak_settings:
        raise RuntimeError(
            "Refusing to start with development security secrets: "
            + ", ".join(weak_settings)
        )

    if "*" in CORS_ALLOWED_ORIGINS:
        raise RuntimeError("CORS_ALLOWED_ORIGINS must not be '*' in production")

    if "*" in TRUSTED_HOSTS:
        raise RuntimeError("TRUSTED_HOSTS must not be '*' in production")

    if not 15 <= SESSION_PRESENCE_TIMEOUT_SECONDS <= SESSION_EXPIRY_SECONDS:
        raise RuntimeError(
            "SESSION_PRESENCE_TIMEOUT_SECONDS must be between 15 seconds and "
            "SESSION_EXPIRY_SECONDS"
        )
