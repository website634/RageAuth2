import hashlib
import re
import secrets
from collections.abc import Iterable

TOKEN_PREFIX = "rgr_"
TOKEN_BYTES = 32
TOKEN_PREFIX_DISPLAY_LENGTH = 12

PROFILE_READ = "profile:read"
LICENSES_READ = "licenses:read"
LICENSES_GENERATE = "licenses:generate"
LICENSES_MANAGE = "licenses:manage"
ANALYTICS_READ = "analytics:read"
USERS_READ = "users:read"
USERS_RESET_HWID = "users:reset_hwid"
USERS_RESET_GPU_HWID = "users:reset_gpu_hwid"
USERS_ADD_TIME = "users:add_time"

ALL_RESELLER_SCOPES = frozenset(
    {
        PROFILE_READ,
        LICENSES_READ,
        LICENSES_GENERATE,
        LICENSES_MANAGE,
        ANALYTICS_READ,
        USERS_READ,
        USERS_RESET_HWID,
        USERS_RESET_GPU_HWID,
        USERS_ADD_TIME,
    }
)

# Stored grants are preserved so the temporary policy can be reversed without
# rotating reseller credentials. Runtime authorization is capped to this set.
ACTIVE_RESELLER_API_SCOPES = frozenset(
    {
        PROFILE_READ,
        LICENSES_READ,
        ANALYTICS_READ,
        USERS_READ,
        USERS_RESET_HWID,
        USERS_RESET_GPU_HWID,
    }
)
DISABLED_RESELLER_API_SCOPES = ALL_RESELLER_SCOPES - ACTIVE_RESELLER_API_SCOPES

_TOKEN_PATTERN = re.compile(r"^rgr_[A-Za-z0-9_-]{43}$")


def generate_access_token() -> tuple[str, str, str]:
    token = f"{TOKEN_PREFIX}{secrets.token_urlsafe(TOKEN_BYTES)}"
    return token, hash_access_token(token), token[:TOKEN_PREFIX_DISPLAY_LENGTH]


def hash_access_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_access_token(token: str) -> bool:
    return bool(_TOKEN_PATTERN.fullmatch(token))


def validate_scopes(scopes: Iterable[str]) -> list[str]:
    normalized = sorted(set(scopes))
    if not normalized:
        raise ValueError("At least one reseller scope is required")
    unsupported = sorted(set(normalized) - ALL_RESELLER_SCOPES)
    if unsupported:
        raise ValueError(f"Unsupported reseller scopes: {', '.join(unsupported)}")
    return normalized


def effective_scopes(scopes: Iterable[str]) -> list[str]:
    validated = validate_scopes(scopes)
    return sorted(set(validated) & ACTIVE_RESELLER_API_SCOPES)
