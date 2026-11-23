import base64
import binascii
import os
import re
import stat
from urllib.parse import parse_qs, urlparse
from uuid import UUID

try:
    import dotenv

    dotenv.load_dotenv()
except ModuleNotFoundError:
    pass

_RAW_ENVIRONMENT = os.environ.get("ENVIRONMENT", "development").lower()
_FILE_BACKED_SETTINGS: set[str] = set()


def _file_backed_setting(
    name: str,
    default: str | None = None,
    *,
    maximum_bytes: int = 16 * 1024,
) -> str | None:
    inline_value = os.environ.get(name)
    file_path = os.environ.get(f"{name}_FILE", "").strip()
    if inline_value is not None and file_path:
        raise RuntimeError(f"{name} and {name}_FILE cannot both be configured")
    if not file_path:
        return inline_value if inline_value is not None else default
    if not os.path.isabs(file_path):
        raise RuntimeError(f"{name}_FILE must be an absolute path")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(file_path, flags)
        try:
            details = os.fstat(descriptor)
            value = os.read(descriptor, maximum_bytes + 2)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RuntimeError(f"Unable to read {name}_FILE") from error

    if (
        not stat.S_ISREG(details.st_mode)
        or len(value) < 1
        or len(value) > maximum_bytes + 1
        or (
            _RAW_ENVIRONMENT == "production"
            and os.name != "nt"
            and details.st_mode & 0o077
        )
    ):
        raise RuntimeError(f"{name}_FILE is unsafe")
    value = value.rstrip(b"\r\n")
    if not value or b"\x00" in value or b"\r" in value or b"\n" in value:
        raise RuntimeError(f"{name}_FILE must contain one non-empty value")
    try:
        decoded = value.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"{name}_FILE must contain UTF-8") from error
    _FILE_BACKED_SETTINGS.add(name)
    return decoded


PROJECT_NAME = os.environ.get("PROJECT_NAME") or "RageAuth"
API_PREFIX = os.environ.get("API_PREFIX") or "/api"
ENVIRONMENT = _RAW_ENVIRONMENT
DATABASE_URI = (
    _file_backed_setting("DATABASE_URI")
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
ADMIN_PASSWORD = _file_backed_setting("ADMIN_PASSWORD") or DEFAULT_ADMIN_PASSWORD_HASH
SECRET_KEY = _file_backed_setting("SECRET_KEY") or "secret"
CORE_REDIS_SESSION_KEY_B64 = _file_backed_setting("CORE_REDIS_SESSION_KEY_B64")
if CORE_REDIS_SESSION_KEY_B64 is not None and _RAW_ENVIRONMENT == "production":
    if "CORE_REDIS_SESSION_KEY_B64" not in _FILE_BACKED_SETTINGS:
        raise RuntimeError("CORE_REDIS_SESSION_KEY_B64 must be file-backed in production")
if CORE_REDIS_SESSION_KEY_B64 is not None:
    try:
        if len(base64.b64decode(CORE_REDIS_SESSION_KEY_B64, validate=True)) != 32:
            raise ValueError
    except (ValueError, binascii.Error):
        raise RuntimeError("CORE_REDIS_SESSION_KEY_B64 must encode 32 bytes") from None
CORE_REDIS_ALLOW_LEGACY_SESSION_READ = (
    os.getenv("CORE_REDIS_ALLOW_LEGACY_SESSION_READ", "true").lower() == "true"
)
SECRET_CRYPTO_MASTER_KEY_B64 = _file_backed_setting(
    "SECRET_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-secret-crypto-key-32-bytes!!").decode("utf-8")
LOCAL_FILE_STORAGE_PATH = os.environ.get("LOCAL_FILE_STORAGE_PATH") or "./storage"
FILE_CRYPTO_MASTER_KEY_B64 = _file_backed_setting(
    "FILE_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-file-encryption-key-32bytes!").decode("utf-8")
REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64 = _file_backed_setting(
    "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-request-signing-key-32bytes!").decode("utf-8")
RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64 = _file_backed_setting(
    "RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64"
) or base64.b64encode(b"dev-response-signing-key-32bytes").decode("utf-8")
REDIS_URL = _file_backed_setting("REDIS_URL") or "redis://localhost:6379/0"
EVENT_QUEUE_REDIS_URL = (
    _file_backed_setting("EVENT_QUEUE_REDIS_URL") or "redis://localhost:6379/1"
)
TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL") or "redis://localhost:6379/2"
V2_CONTROL_PLANE_ENABLED = (
    os.environ.get("V2_CONTROL_PLANE_ENABLED", "false").lower() == "true"
)
V2_LICENSE_HARD_RESET_ENABLED = (
    os.environ.get("V2_LICENSE_HARD_RESET_ENABLED", "false").lower() == "true"
)
V2_APPLICATION_ID = os.environ.get("V2_APPLICATION_ID", "").strip().lower()
V2_ADDITIONAL_APPLICATIONS_FILE = os.environ.get(
    "V2_ADDITIONAL_APPLICATIONS_FILE", ""
).strip()
V2_GATEWAY_ADMIN_BASE_URL = os.environ.get(
    "V2_GATEWAY_ADMIN_BASE_URL", "http://gateway-a:3000/admin"
).rstrip("/")
V2_GATEWAY_ADMIN_KEY_FILE = os.environ.get(
    "V2_GATEWAY_ADMIN_KEY_FILE",
    "/run/rageauth-v2-control-secrets/gateway-admin-key",
)
V2_GATEWAY_ADMIN_SIGNING_KEY_FILE = os.environ.get(
    "V2_GATEWAY_ADMIN_SIGNING_KEY_FILE",
    "/run/rageauth-v2-control-secrets/gateway-admin-signing-key",
)
V2_GATEWAY_ADMIN_CA_FILE = os.environ.get(
    "V2_GATEWAY_ADMIN_CA_FILE",
    "/run/rageauth-v2-control-secrets/admin-gateway-ca.pem",
)
V2_GATEWAY_ADMIN_CLIENT_CERT_FILE = os.environ.get(
    "V2_GATEWAY_ADMIN_CLIENT_CERT_FILE",
    "/run/rageauth-v2-control-secrets/admin-gateway-client.pem",
)
V2_GATEWAY_ADMIN_CLIENT_KEY_FILE = os.environ.get(
    "V2_GATEWAY_ADMIN_CLIENT_KEY_FILE",
    "/run/rageauth-v2-control-secrets/admin-gateway-client.key",
)
V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64 = os.environ.get(
    "V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64", ""
).strip()
V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64 = os.environ.get(
    "V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64", ""
).strip()
V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE = os.environ.get(
    "V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE",
    "/run/rageauth-v2-control-secrets/gateway-admin-approval-private.pem",
)
V2_APPROVER_USERNAME = os.environ.get("V2_APPROVER_USERNAME", "").strip()
V2_APPROVER_PASSWORD_HASH_FILE = os.environ.get(
    "V2_APPROVER_PASSWORD_HASH_FILE",
    "/run/rageauth-v2-control-secrets/approver-password-hash",
)
V2_SCOPED_ADMIN_ACCOUNTS_FILE = os.environ.get(
    "V2_SCOPED_ADMIN_ACCOUNTS_FILE", ""
).strip()
V2_GATEWAY_REQUEST_TIMEOUT_SECONDS = float(
    os.environ.get("V2_GATEWAY_REQUEST_TIMEOUT_SECONDS", "5.0")
)
V2_GATEWAY_MAX_RESPONSE_BYTES = int(
    os.environ.get("V2_GATEWAY_MAX_RESPONSE_BYTES", str(1024 * 1024))
)
V2_CLIENT_FILE_MAX_BYTES = int(
    os.environ.get("V2_CLIENT_FILE_MAX_BYTES", str(16 * 1024 * 1024))
)
PUBLIC_STATUS_CACHE_SECONDS = int(os.environ.get("PUBLIC_STATUS_CACHE_SECONDS", "15"))
PUBLIC_STATUS_CHECK_TIMEOUT_SECONDS = float(
    os.environ.get("PUBLIC_STATUS_CHECK_TIMEOUT_SECONDS", "2.0")
)
PUBLIC_STATUS_FRONTEND_HEALTH_URL = os.environ.get(
    "PUBLIC_STATUS_FRONTEND_HEALTH_URL",
    "http://authgate-frontend:3000/api/health",
)
PUBLIC_STATUS_RAGEBYTE_GATEWAY_URL = os.environ.get(
    "PUBLIC_STATUS_RAGEBYTE_GATEWAY_URL",
    "http://secure-loader-gateway:3000",
)
PUBLIC_STATUS_COD_GATEWAY_URL = os.environ.get(
    "PUBLIC_STATUS_COD_GATEWAY_URL",
    "http://cod-secure-loader-gateway:3000",
)
SESSION_EXPIRY_SECONDS = int(os.environ.get("SESSION_EXPIRY_SECONDS", "300"))
SESSION_PRESENCE_TIMEOUT_SECONDS = int(
    os.environ.get("SESSION_PRESENCE_TIMEOUT_SECONDS", "75")
)
DLL_PRESENCE_ENABLED = os.environ.get("DLL_PRESENCE_ENABLED", "false").lower() == "true"
DLL_PRESENCE_APPLICATION_ID = (
    os.environ.get("DLL_PRESENCE_APPLICATION_ID", "").strip().lower()
)
DLL_PRESENCE_LEASE_SECONDS = int(os.environ.get("DLL_PRESENCE_LEASE_SECONDS", "95"))
DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE = int(
    os.environ.get("DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE", "12")
)
DLL_PRESENCE_IP_RATE_LIMIT_PER_MINUTE = int(
    os.environ.get("DLL_PRESENCE_IP_RATE_LIMIT_PER_MINUTE", "240")
)
WEBSITE_HWID_RESET_ENABLED = (
    os.environ.get("WEBSITE_HWID_RESET_ENABLED", "false").lower() == "true"
)
WEBSITE_HWID_RESET_API_KEY_SHA256 = (
    os.environ.get("WEBSITE_HWID_RESET_API_KEY_SHA256", "").strip().lower()
)
WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS = tuple(
    application_id.strip()
    for application_id in os.environ.get(
        "WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS", ""
    ).split(",")
    if application_id.strip()
)
WEBSITE_HWID_RESET_RATE_LIMIT_PER_MINUTE = int(
    os.environ.get("WEBSITE_HWID_RESET_RATE_LIMIT_PER_MINUTE", "30")
)
WEBSITE_HWID_RESET_COOLDOWN_SECONDS = int(
    os.environ.get("WEBSITE_HWID_RESET_COOLDOWN_SECONDS", "60")
)
LICENSE_GATE_ALLOWED_APPLICATION_IDS = tuple(
    application_id.strip()
    for application_id in os.environ.get(
        "LICENSE_GATE_ALLOWED_APPLICATION_IDS", ""
    ).split(",")
    if application_id.strip()
)

DISCORD_BOT_ENABLED = os.environ.get("DISCORD_BOT_ENABLED", "false").lower() == "true"
DISCORD_BOT_SERVICE_TOKEN = os.environ.get("DISCORD_BOT_SERVICE_TOKEN", "")
DISCORD_BOT_SIGNING_KEY = os.environ.get("DISCORD_BOT_SIGNING_KEY", "")
DISCORD_BOT_APPROVAL_BASE_URL = os.environ.get(
    "DISCORD_BOT_APPROVAL_BASE_URL", "http://localhost:3000/app/admin/discord-bot"
).rstrip("/")
DISCORD_BOT_CHALLENGE_TTL_SECONDS = int(
    os.environ.get("DISCORD_BOT_CHALLENGE_TTL_SECONDS", "300")
)
DISCORD_BOT_SESSION_TTL_SECONDS = int(
    os.environ.get("DISCORD_BOT_SESSION_TTL_SECONDS", "3600")
)
DISCORD_BOT_SIGNATURE_WINDOW_SECONDS = int(
    os.environ.get("DISCORD_BOT_SIGNATURE_WINDOW_SECONDS", "30")
)
DISCORD_BOT_RATE_LIMIT_PER_MINUTE = int(
    os.environ.get("DISCORD_BOT_RATE_LIMIT_PER_MINUTE", "300")
)
DISCORD_BOT_MAX_KEYS_PER_COMMAND = int(
    os.environ.get("DISCORD_BOT_MAX_KEYS_PER_COMMAND", "25")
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
RATE_LIMITING_ENABLED = (
    os.environ.get("RATE_LIMITING_ENABLED", "true").lower() == "true"
)
RATE_LIMIT_REDIS_URL = _file_backed_setting("RATE_LIMIT_REDIS_URL") or REDIS_URL
RATE_LIMIT_GENERAL_PER_MINUTE = int(
    os.environ.get("RATE_LIMIT_GENERAL_PER_MINUTE", "600")
)
RATE_LIMIT_AUTH_PER_MINUTE = int(os.environ.get("RATE_LIMIT_AUTH_PER_MINUTE", "20"))
RATE_LIMIT_WRITE_PER_MINUTE = int(os.environ.get("RATE_LIMIT_WRITE_PER_MINUTE", "120"))
RESELLER_TOKEN_RATE_LIMIT_PER_MINUTE = int(
    os.environ.get("RESELLER_TOKEN_RATE_LIMIT_PER_MINUTE", "600")
)
RESELLER_INTEGRATION_PUBLIC_BASE_URL = os.environ.get(
    "RESELLER_INTEGRATION_PUBLIC_BASE_URL",
    "https://api.ragebyte.xyz/v2-control-api/reseller/instances",
).rstrip("/")
RESELLER_INTEGRATION_DOCUMENTATION_URL = os.environ.get(
    "RESELLER_INTEGRATION_DOCUMENTATION_URL",
    "https://api.ragebyte.xyz/v2-admin/documentation/v2-reseller-integration",
).rstrip("/")
RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS = int(
    os.environ.get("RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS", "90")
)
RESELLER_INTEGRATION_MAX_BODY_BYTES = int(
    os.environ.get("RESELLER_INTEGRATION_MAX_BODY_BYTES", str(1024 * 1024))
)
RESELLER_INTEGRATION_MAX_RESPONSE_BYTES = int(
    os.environ.get("RESELLER_INTEGRATION_MAX_RESPONSE_BYTES", str(16 * 1024 * 1024))
)
MAX_REQUEST_BODY_BYTES = int(
    os.environ.get("MAX_REQUEST_BODY_BYTES", str(50 * 1024 * 1024))
)
FILE_API_SIGNATURE_WINDOW_SECONDS = int(
    os.environ.get("FILE_API_SIGNATURE_WINDOW_SECONDS", "30")
)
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
    os.environ.get("ALLOW_PASSWORD_RESET_TOKEN_RESPONSE", "false").lower() == "true"
)
LOG_MONITOR_DISCORD_WEBHOOK_URL = os.environ.get(
    "LOG_MONITOR_DISCORD_WEBHOOK_URL", ""
).strip()
LOG_MONITOR_CONFIG_REDIS_URL = (
    _file_backed_setting("LOG_MONITOR_CONFIG_REDIS_URL") or ""
).strip()
LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 = (
    _file_backed_setting("LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64") or ""
).strip()
LOG_MONITOR_CONFIG_REFRESH_SECONDS = float(
    os.environ.get("LOG_MONITOR_CONFIG_REFRESH_SECONDS", "5.0")
)
LOG_MONITOR_TEST_RATE_LIMIT_PER_MINUTE = int(
    os.environ.get("LOG_MONITOR_TEST_RATE_LIMIT_PER_MINUTE", "3")
)
LOG_MONITOR_HASH_KEY = os.environ.get("LOG_MONITOR_HASH_KEY", "").strip()
LOG_MONITOR_SERVICE_NAME = os.environ.get(
    "LOG_MONITOR_SERVICE_NAME", "rageauth-core"
).strip()
LOG_MONITOR_INCLUDE_IP = (
    os.environ.get("LOG_MONITOR_INCLUDE_IP", "false").lower() == "true"
)
LOG_MONITOR_QUEUE_LIMIT = int(os.environ.get("LOG_MONITOR_QUEUE_LIMIT", "1000"))
LOG_MONITOR_FLUSH_INTERVAL_SECONDS = float(
    os.environ.get("LOG_MONITOR_FLUSH_INTERVAL_SECONDS", "1.0")
)
LOG_MONITOR_REQUEST_TIMEOUT_SECONDS = float(
    os.environ.get("LOG_MONITOR_REQUEST_TIMEOUT_SECONDS", "5.0")
)
LOG_MONITOR_MAX_RETRIES = int(os.environ.get("LOG_MONITOR_MAX_RETRIES", "2"))
SECURITY_AUDIT_LOG_PATH = os.environ.get("SECURITY_AUDIT_LOG_PATH", "").strip()
SECURITY_AUDIT_LOG_REQUIRED = (
    os.environ.get("SECURITY_AUDIT_LOG_REQUIRED", "false").lower() == "true"
)
OPERATIONAL_AUDIT_ENABLED = (
    os.environ.get("OPERATIONAL_AUDIT_ENABLED", "true").lower() == "true"
)
OPERATIONAL_AUDIT_LOG_LEVEL = (
    os.environ.get("OPERATIONAL_AUDIT_LOG_LEVEL", "INFO").strip().upper()
)
OPERATIONAL_AUDIT_REQUESTS = (
    os.environ.get("OPERATIONAL_AUDIT_REQUESTS", "true").lower() == "true"
)
OPERATIONAL_AUDIT_COMMANDS = (
    os.environ.get("OPERATIONAL_AUDIT_COMMANDS", "true").lower() == "true"
)
OPERATIONAL_AUDIT_WORKER_JOBS = (
    os.environ.get("OPERATIONAL_AUDIT_WORKER_JOBS", "true").lower() == "true"
)
OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS = (
    os.environ.get("OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS", "true").lower() == "true"
)

_DEFAULT_SECRET_VALUES = {
    "secret",
    base64.b64encode(b"dev-secret-crypto-key-32-bytes!!").decode("utf-8"),
    base64.b64encode(b"dev-file-encryption-key-32bytes!").decode("utf-8"),
    base64.b64encode(b"dev-request-signing-key-32bytes!").decode("utf-8"),
    base64.b64encode(b"dev-response-signing-key-32bytes").decode("utf-8"),
}


def validate_security_config():
    _validate_log_monitor_config()
    _validate_public_status_config()
    _validate_reseller_integration_config()
    _validate_v2_control_plane_config()
    _validate_v2_storage_config()
    _validate_v2_client_file_config()
    _validate_dll_presence_config()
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

    if ENVIRONMENT == "production" and V2_CONTROL_PLANE_ENABLED:
        required_file_backed_settings = {
            "DATABASE_URI",
            "ADMIN_PASSWORD",
            "SECRET_KEY",
            "SECRET_CRYPTO_MASTER_KEY_B64",
            "FILE_CRYPTO_MASTER_KEY_B64",
            "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
            "RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
            "REDIS_URL",
            "EVENT_QUEUE_REDIS_URL",
            "RATE_LIMIT_REDIS_URL",
            "LOG_MONITOR_CONFIG_REDIS_URL",
            "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64",
        }
        missing = sorted(required_file_backed_settings - _FILE_BACKED_SETTINGS)
        if missing:
            raise RuntimeError(
                "V2 production secrets must be file-backed: " + ", ".join(missing)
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

    if not 10 <= FILE_API_SIGNATURE_WINDOW_SECONDS <= 120:
        raise RuntimeError(
            "FILE_API_SIGNATURE_WINDOW_SECONDS must be between 10 and 120"
        )

    if WEBSITE_HWID_RESET_ENABLED:
        website_api_errors = []
        if not re.fullmatch(r"[0-9a-f]{64}", WEBSITE_HWID_RESET_API_KEY_SHA256):
            website_api_errors.append("WEBSITE_HWID_RESET_API_KEY_SHA256")
        if not WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS:
            website_api_errors.append("WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS")
        else:
            try:
                parsed_ids = [
                    UUID(application_id)
                    for application_id in WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS
                ]
                if len(parsed_ids) != len(set(parsed_ids)):
                    raise ValueError("duplicate application IDs")
            except ValueError:
                website_api_errors.append("WEBSITE_HWID_RESET_ALLOWED_APPLICATION_IDS")
        if website_api_errors:
            raise RuntimeError(
                "Invalid website HWID reset API configuration: "
                + ", ".join(website_api_errors)
            )

    if not 1 <= WEBSITE_HWID_RESET_RATE_LIMIT_PER_MINUTE <= 600:
        raise RuntimeError(
            "WEBSITE_HWID_RESET_RATE_LIMIT_PER_MINUTE must be between 1 and 600"
        )
    if not 10 <= WEBSITE_HWID_RESET_COOLDOWN_SECONDS <= 86400:
        raise RuntimeError(
            "WEBSITE_HWID_RESET_COOLDOWN_SECONDS must be between 10 and 86400"
        )

    try:
        license_gate_ids = [
            UUID(application_id)
            for application_id in LICENSE_GATE_ALLOWED_APPLICATION_IDS
        ]
        if len(license_gate_ids) != len(set(license_gate_ids)):
            raise ValueError("duplicate application IDs")
    except ValueError as error:
        raise RuntimeError(
            "LICENSE_GATE_ALLOWED_APPLICATION_IDS must contain unique UUIDs"
        ) from error

    if DISCORD_BOT_ENABLED:
        discord_secret_errors = []
        if len(DISCORD_BOT_SERVICE_TOKEN) < 32:
            discord_secret_errors.append("DISCORD_BOT_SERVICE_TOKEN")
        if len(DISCORD_BOT_SIGNING_KEY) < 32:
            discord_secret_errors.append("DISCORD_BOT_SIGNING_KEY")
        if not DISCORD_BOT_APPROVAL_BASE_URL.startswith("https://"):
            discord_secret_errors.append("DISCORD_BOT_APPROVAL_BASE_URL")
        if discord_secret_errors:
            raise RuntimeError(
                "Invalid Discord bot security configuration: "
                + ", ".join(discord_secret_errors)
            )

    if not 60 <= DISCORD_BOT_CHALLENGE_TTL_SECONDS <= 900:
        raise RuntimeError(
            "DISCORD_BOT_CHALLENGE_TTL_SECONDS must be between 60 and 900"
        )
    if not 300 <= DISCORD_BOT_SESSION_TTL_SECONDS <= 86400:
        raise RuntimeError(
            "DISCORD_BOT_SESSION_TTL_SECONDS must be between 300 and 86400"
        )
    if not 10 <= DISCORD_BOT_SIGNATURE_WINDOW_SECONDS <= 120:
        raise RuntimeError(
            "DISCORD_BOT_SIGNATURE_WINDOW_SECONDS must be between 10 and 120"
        )
    if not 1 <= DISCORD_BOT_MAX_KEYS_PER_COMMAND <= 100:
        raise RuntimeError("DISCORD_BOT_MAX_KEYS_PER_COMMAND must be between 1 and 100")


def _validate_v2_client_file_config():
    if not 1024 <= V2_CLIENT_FILE_MAX_BYTES <= 64 * 1024 * 1024:
        raise RuntimeError("V2_CLIENT_FILE_MAX_BYTES must be between 1024 and 67108864")


def _validate_dll_presence_config():
    if not DLL_PRESENCE_ENABLED:
        return

    errors = []
    try:
        application_id = UUID(DLL_PRESENCE_APPLICATION_ID)
        if str(application_id) != DLL_PRESENCE_APPLICATION_ID:
            raise ValueError("non-canonical application ID")
    except ValueError:
        errors.append("DLL_PRESENCE_APPLICATION_ID")

    if not V2_CONTROL_PLANE_ENABLED:
        errors.append("V2_CONTROL_PLANE_ENABLED")
    if DLL_PRESENCE_APPLICATION_ID != V2_APPLICATION_ID:
        errors.append("V2_APPLICATION_ID")
    if not 75 <= DLL_PRESENCE_LEASE_SECONDS <= 300:
        errors.append("DLL_PRESENCE_LEASE_SECONDS")
    if not 3 <= DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE <= 120:
        errors.append("DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE")
    if not 30 <= DLL_PRESENCE_IP_RATE_LIMIT_PER_MINUTE <= 3000:
        errors.append("DLL_PRESENCE_IP_RATE_LIMIT_PER_MINUTE")

    if errors:
        raise RuntimeError("Invalid DLL presence configuration: " + ", ".join(errors))


def _validate_log_monitor_config():
    if not 10 <= LOG_MONITOR_QUEUE_LIMIT <= 10000:
        raise RuntimeError("LOG_MONITOR_QUEUE_LIMIT must be between 10 and 10000")
    if not 0.25 <= LOG_MONITOR_FLUSH_INTERVAL_SECONDS <= 30:
        raise RuntimeError(
            "LOG_MONITOR_FLUSH_INTERVAL_SECONDS must be between 0.25 and 30"
        )
    if not 1 <= LOG_MONITOR_REQUEST_TIMEOUT_SECONDS <= 30:
        raise RuntimeError(
            "LOG_MONITOR_REQUEST_TIMEOUT_SECONDS must be between 1 and 30"
        )
    if not 0 <= LOG_MONITOR_MAX_RETRIES <= 5:
        raise RuntimeError("LOG_MONITOR_MAX_RETRIES must be between 0 and 5")
    if not 1 <= LOG_MONITOR_CONFIG_REFRESH_SECONDS <= 60:
        raise RuntimeError(
            "LOG_MONITOR_CONFIG_REFRESH_SECONDS must be between 1 and 60"
        )
    if not 1 <= LOG_MONITOR_TEST_RATE_LIMIT_PER_MINUTE <= 20:
        raise RuntimeError(
            "LOG_MONITOR_TEST_RATE_LIMIT_PER_MINUTE must be between 1 and 20"
        )
    if not LOG_MONITOR_SERVICE_NAME or len(LOG_MONITOR_SERVICE_NAME) > 80:
        raise RuntimeError(
            "LOG_MONITOR_SERVICE_NAME must be between 1 and 80 characters"
        )
    if SECURITY_AUDIT_LOG_REQUIRED and not SECURITY_AUDIT_LOG_PATH:
        raise RuntimeError(
            "SECURITY_AUDIT_LOG_PATH is required when "
            "SECURITY_AUDIT_LOG_REQUIRED is true"
        )
    if SECURITY_AUDIT_LOG_PATH and not os.path.isabs(SECURITY_AUDIT_LOG_PATH):
        raise RuntimeError("SECURITY_AUDIT_LOG_PATH must be an absolute path")
    if OPERATIONAL_AUDIT_LOG_LEVEL not in {
        "DEBUG",
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
    }:
        raise RuntimeError(
            "OPERATIONAL_AUDIT_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR, or CRITICAL"
        )
    runtime_config_values = (
        LOG_MONITOR_CONFIG_REDIS_URL,
        LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64,
    )
    if any(runtime_config_values) and not all(runtime_config_values):
        raise RuntimeError(
            "LOG_MONITOR_CONFIG_REDIS_URL and "
            "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 must be configured together"
        )
    if LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64:
        try:
            runtime_config_key = base64.b64decode(
                LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64, validate=True
            )
        except (ValueError, TypeError, binascii.Error) as exc:
            raise RuntimeError(
                "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 must be valid base64"
            ) from exc
        if len(runtime_config_key) != 32:
            raise RuntimeError(
                "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 must decode to 32 bytes"
            )
    if not LOG_MONITOR_DISCORD_WEBHOOK_URL:
        return

    parsed = urlparse(LOG_MONITOR_DISCORD_WEBHOOK_URL)
    hostname = (parsed.hostname or "").lower()
    trusted_host = hostname in {"discord.com", "discordapp.com"} or hostname.endswith(
        (".discord.com", ".discordapp.com")
    )
    if (
        parsed.scheme != "https"
        or not trusted_host
        or not re.fullmatch(r"/api/webhooks/\d+/[A-Za-z0-9._-]+/?", parsed.path)
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError(
            "LOG_MONITOR_DISCORD_WEBHOOK_URL must be a valid Discord HTTPS webhook URL"
        )
    if len(LOG_MONITOR_HASH_KEY or SECRET_KEY) < 32:
        raise RuntimeError(
            "LOG_MONITOR_HASH_KEY or SECRET_KEY must be at least 32 characters when monitoring is enabled"
        )


def _validate_public_status_config():
    if not 5 <= PUBLIC_STATUS_CACHE_SECONDS <= 60:
        raise RuntimeError("PUBLIC_STATUS_CACHE_SECONDS must be between 5 and 60")
    if not 0.25 <= PUBLIC_STATUS_CHECK_TIMEOUT_SECONDS <= 5:
        raise RuntimeError(
            "PUBLIC_STATUS_CHECK_TIMEOUT_SECONDS must be between 0.25 and 5"
        )
    for name, value in (
        ("PUBLIC_STATUS_FRONTEND_HEALTH_URL", PUBLIC_STATUS_FRONTEND_HEALTH_URL),
        ("PUBLIC_STATUS_RAGEBYTE_GATEWAY_URL", PUBLIC_STATUS_RAGEBYTE_GATEWAY_URL),
        ("PUBLIC_STATUS_COD_GATEWAY_URL", PUBLIC_STATUS_COD_GATEWAY_URL),
    ):
        parsed = urlparse(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(f"{name} must be a valid HTTP(S) URL")


def _validate_reseller_integration_config():
    if not 30 <= RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS <= 300:
        raise RuntimeError(
            "RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS must be between 30 and 300"
        )
    if not 1024 <= RESELLER_INTEGRATION_MAX_BODY_BYTES <= 4 * 1024 * 1024:
        raise RuntimeError(
            "RESELLER_INTEGRATION_MAX_BODY_BYTES must be between 1 KiB and 4 MiB"
        )
    if not (1024 * 1024 <= RESELLER_INTEGRATION_MAX_RESPONSE_BYTES <= 64 * 1024 * 1024):
        raise RuntimeError(
            "RESELLER_INTEGRATION_MAX_RESPONSE_BYTES must be between 1 MiB and 64 MiB"
        )

    public_base = urlparse(RESELLER_INTEGRATION_PUBLIC_BASE_URL)
    docs_url = urlparse(RESELLER_INTEGRATION_DOCUMENTATION_URL)
    for name, parsed in (
        ("RESELLER_INTEGRATION_PUBLIC_BASE_URL", public_base),
        ("RESELLER_INTEGRATION_DOCUMENTATION_URL", docs_url),
    ):
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(f"{name} must be a valid HTTP(S) URL")
        if ENVIRONMENT == "production" and parsed.scheme != "https":
            raise RuntimeError(f"{name} must use HTTPS in production")
    if not public_base.path.endswith("/reseller/instances"):
        raise RuntimeError(
            "RESELLER_INTEGRATION_PUBLIC_BASE_URL must end with /reseller/instances"
        )


def _validate_v2_storage_config():
    if not V2_CONTROL_PLANE_ENABLED or ENVIRONMENT != "production":
        return

    errors = []
    database = urlparse(DATABASE_URI)
    database_query = parse_qs(database.query, keep_blank_values=True)
    if (
        database.scheme != "postgresql+psycopg"
        or not database.hostname
        or not database.username
        or not database.password
        or database_query.get("sslmode") != ["verify-full"]
        or len(database_query.get("sslrootcert", [])) != 1
        or not os.path.isabs(database_query.get("sslrootcert", [""])[0])
        or len(database_query.get("sslcert", [])) != 1
        or not os.path.isabs(database_query.get("sslcert", [""])[0])
        or len(database_query.get("sslkey", [])) != 1
        or not os.path.isabs(database_query.get("sslkey", [""])[0])
    ):
        errors.append("DATABASE_URI")

    redis_databases = []
    for name, value in (
        ("REDIS_URL", REDIS_URL),
        ("EVENT_QUEUE_REDIS_URL", EVENT_QUEUE_REDIS_URL),
        ("RATE_LIMIT_REDIS_URL", RATE_LIMIT_REDIS_URL),
        ("LOG_MONITOR_CONFIG_REDIS_URL", LOG_MONITOR_CONFIG_REDIS_URL),
    ):
        parsed = urlparse(value)
        query = parse_qs(parsed.query, keep_blank_values=True)
        database_name = parsed.path.removeprefix("/")
        if (
            parsed.scheme != "rediss"
            or not parsed.hostname
            or not parsed.username
            or parsed.username == "default"
            or not parsed.password
            or len(parsed.password) < 32
            or not database_name.isdigit()
            or query.get("ssl_cert_reqs") != ["required"]
            or len(query.get("ssl_ca_certs", [])) != 1
            or not os.path.isabs(query.get("ssl_ca_certs", [""])[0])
        ):
            errors.append(name)
        if name != "RATE_LIMIT_REDIS_URL":
            redis_databases.append(database_name)
    if len(set(redis_databases)) != len(redis_databases):
        errors.append("V2_REDIS_DATABASE_SEPARATION")

    if errors:
        raise RuntimeError(
            "Invalid V2 storage transport configuration: " + ", ".join(errors)
        )


def _validate_v2_control_plane_config():
    if V2_LICENSE_HARD_RESET_ENABLED and not V2_CONTROL_PLANE_ENABLED:
        raise RuntimeError(
            "V2_LICENSE_HARD_RESET_ENABLED requires V2_CONTROL_PLANE_ENABLED"
        )
    if not V2_CONTROL_PLANE_ENABLED:
        return

    errors = []
    try:
        parsed_application_id = UUID(V2_APPLICATION_ID)
        if str(parsed_application_id) != V2_APPLICATION_ID:
            raise ValueError("non-canonical application ID")
    except ValueError:
        errors.append("V2_APPLICATION_ID")

    parsed_url = urlparse(V2_GATEWAY_ADMIN_BASE_URL)
    if (
        parsed_url.scheme not in {"http", "https"}
        or not parsed_url.hostname
        or parsed_url.path != "/admin"
        or parsed_url.params
        or parsed_url.query
        or parsed_url.fragment
        or parsed_url.username
        or parsed_url.password
    ):
        errors.append("V2_GATEWAY_ADMIN_BASE_URL")
    elif ENVIRONMENT == "production" and parsed_url.scheme != "https":
        errors.append("V2_GATEWAY_ADMIN_BASE_URL")

    if (
        not V2_APPROVER_USERNAME
        or len(V2_APPROVER_USERNAME) > 128
        or V2_APPROVER_USERNAME == ADMIN_USERNAME
    ):
        errors.append("V2_APPROVER_USERNAME")

    for name, path in (
        ("V2_GATEWAY_ADMIN_KEY_FILE", V2_GATEWAY_ADMIN_KEY_FILE),
        (
            "V2_GATEWAY_ADMIN_SIGNING_KEY_FILE",
            V2_GATEWAY_ADMIN_SIGNING_KEY_FILE,
        ),
        (
            "V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE",
            V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE,
        ),
        ("V2_APPROVER_PASSWORD_HASH_FILE", V2_APPROVER_PASSWORD_HASH_FILE),
        ("V2_GATEWAY_ADMIN_CA_FILE", V2_GATEWAY_ADMIN_CA_FILE),
        (
            "V2_GATEWAY_ADMIN_CLIENT_CERT_FILE",
            V2_GATEWAY_ADMIN_CLIENT_CERT_FILE,
        ),
        (
            "V2_GATEWAY_ADMIN_CLIENT_KEY_FILE",
            V2_GATEWAY_ADMIN_CLIENT_KEY_FILE,
        ),
    ):
        if not os.path.isabs(path):
            errors.append(name)

    if V2_SCOPED_ADMIN_ACCOUNTS_FILE and not os.path.isabs(
        V2_SCOPED_ADMIN_ACCOUNTS_FILE
    ):
        errors.append("V2_SCOPED_ADMIN_ACCOUNTS_FILE")
    if V2_ADDITIONAL_APPLICATIONS_FILE and not os.path.isabs(
        V2_ADDITIONAL_APPLICATIONS_FILE
    ):
        errors.append("V2_ADDITIONAL_APPLICATIONS_FILE")

    if (
        len(
            {
                V2_GATEWAY_ADMIN_KEY_FILE,
                V2_GATEWAY_ADMIN_SIGNING_KEY_FILE,
                V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE,
                V2_APPROVER_PASSWORD_HASH_FILE,
                V2_GATEWAY_ADMIN_CA_FILE,
                V2_GATEWAY_ADMIN_CLIENT_CERT_FILE,
                V2_GATEWAY_ADMIN_CLIENT_KEY_FILE,
            }
        )
        != 7
    ):
        errors.append("V2_CONTROL_PLANE_SECRET_FILES")
    if parsed_url.scheme == "https":
        pins = (
            V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64,
            V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64,
        )
        for pin in pins:
            try:
                decoded = base64.b64decode(pin, validate=True)
                if len(decoded) != 32 or base64.b64encode(decoded).decode() != pin:
                    raise ValueError("non-canonical pin")
            except (binascii.Error, ValueError):
                errors.append("V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64")
                break
        if pins[0] == pins[1]:
            errors.append("V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64")
    if not 1.0 <= V2_GATEWAY_REQUEST_TIMEOUT_SECONDS <= 10.0:
        errors.append("V2_GATEWAY_REQUEST_TIMEOUT_SECONDS")
    if not 4096 <= V2_GATEWAY_MAX_RESPONSE_BYTES <= 4 * 1024 * 1024:
        errors.append("V2_GATEWAY_MAX_RESPONSE_BYTES")
    if errors:
        raise RuntimeError(
            "Invalid V2 control-plane configuration: " + ", ".join(errors)
        )
