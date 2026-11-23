#!/bin/sh
set -eu

STAGING_ROOT="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
COMPOSE_FILE="$STAGING_ROOT/docker-compose.v2-staging.yml"
COMPOSE_ENV="$STAGING_ROOT/.env.compose"
GENERATED_SECRETS="$STAGING_ROOT/secrets/generated.env"
GATEWAY_ENV="$STAGING_ROOT/secrets/gateway.env"
PUBLIC_CONFIG="$STAGING_ROOT/public-sdk-config.env"
SOURCE_GATEWAY="$STAGING_ROOT/source/gateway"
V1_ENV="$V1_ROOT/.env"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
APPLICATION_ID="${V2_APPLICATION_ID:-715ee98d-a971-49e7-a933-8a43bfe8ee43}"
LOADER_VERSION="${V2_LOADER_VERSION:-2.0.0-staging}"
PUBLIC_BASE_URL="${V2_PUBLIC_BASE_URL:-https://api.ragebyte.xyz/v2-loader-gateway}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

read_env_value() {
    key="$1"
    value="$(
        awk -v key="$key" '
            index($0, key "=") == 1 {
                value = substr($0, length(key) + 2)
            }
            END {
                gsub(/\r$/, "", value)
                print value
            }
        ' "$V1_ENV"
    )"
    case "$value" in
        \"*\") value="${value#\"}"; value="${value%\"}" ;;
        \'*\') value="${value#\'}"; value="${value%\'}" ;;
    esac
    printf '%s' "$value"
}

assert_env_safe() {
    name="$1"
    value="$2"
    [ -n "$value" ] || fail "$name is missing from $V1_ENV"
    printf '%s' "$value" | grep -Eq '^[A-Za-z0-9._~:/+@=-]+$' ||
        fail "$name contains characters that cannot be copied safely into a Docker env file"
}

random_b64() {
    openssl rand -base64 32 | tr -d '\n'
}

random_hex() {
    openssl rand -hex 48
}

base64url_file() {
    openssl base64 -A -in "$1" | tr '+/' '-_' | tr -d '='
}

require_command awk
require_command docker
require_command grep
require_command install
require_command openssl
require_command sha256sum
require_command tail
require_command tr

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -f "$V1_ENV" ] || fail "V1 environment not found at $V1_ENV"
[ -f "$V1_COMPOSE" ] || fail "V1 compose file not found at $V1_COMPOSE"
[ -f "$COMPOSE_FILE" ] || fail "Staging compose file not found at $COMPOSE_FILE"
[ -f "$SOURCE_GATEWAY/Dockerfile" ] || fail "RC5.1 gateway source is missing at $SOURCE_GATEWAY"

backend_container="$(
    docker compose -f "$V1_COMPOSE" --env-file "$V1_ENV" ps -q authgate-backend
)"
[ -n "$backend_container" ] || fail "The V1 backend container is not running"

v1_network="$(
    docker inspect \
        --format '{{range $name, $_ := .NetworkSettings.Networks}}{{printf "%s\n" $name}}{{end}}' \
        "$backend_container" |
        head -n 1
)"
[ -n "$v1_network" ] || fail "Could not determine the V1 Docker network"
docker network inspect "$v1_network" >/dev/null

v1_subnet="$(
    docker network inspect \
        --format '{{range .IPAM.Config}}{{if .Subnet}}{{printf "%s\n" .Subnet}}{{end}}{{end}}' \
        "$v1_network" |
        grep -E '^[0-9]+\.' |
        head -n 1
)"
[ -n "$v1_subnet" ] || fail "Could not determine the V1 Docker IPv4 subnet"

api_key="$(read_env_value LOADER_GATEWAY_RAGEAUTH_API_KEY)"
api_secret="$(read_env_value LOADER_GATEWAY_RAGEAUTH_API_SECRET)"
request_signing_key="$(read_env_value LOADER_GATEWAY_RAGEAUTH_REQUEST_SIGNING_KEY)"
response_signing_key="$(read_env_value LOADER_GATEWAY_RAGEAUTH_RESPONSE_SIGNING_KEY)"
host_header="$(read_env_value LOADER_GATEWAY_RAGEAUTH_HOST_HEADER)"
[ -n "$host_header" ] || host_header="$(read_env_value DOMAIN_NAME)"

assert_env_safe LOADER_GATEWAY_RAGEAUTH_API_KEY "$api_key"
assert_env_safe LOADER_GATEWAY_RAGEAUTH_API_SECRET "$api_secret"
assert_env_safe RAGEAUTH_HOST_HEADER "$host_header"
if [ -n "$request_signing_key" ]; then
    assert_env_safe LOADER_GATEWAY_RAGEAUTH_REQUEST_SIGNING_KEY "$request_signing_key"
fi
if [ -n "$response_signing_key" ]; then
    assert_env_safe LOADER_GATEWAY_RAGEAUTH_RESPONSE_SIGNING_KEY "$response_signing_key"
fi

umask 077
install -d -m 0700 "$STAGING_ROOT/secrets"
install -d -m 0750 "$STAGING_ROOT/state"
install -d -m 0750 "$STAGING_ROOT/state/redis"
install -d -m 0750 -o 10001 -g 10001 "$STAGING_ROOT/state/audit"
install -d -m 0750 -o 10001 -g 10001 "$STAGING_ROOT/state/artifacts"

artifact_path="$STAGING_ROOT/state/artifacts/staging-artifact.txt"
if [ ! -f "$artifact_path" ]; then
    printf 'RageAuth V2 restricted staging artifact\n' >"$artifact_path"
fi
chown 10001:10001 "$artifact_path"
chmod 0440 "$artifact_path"
artifact_sha256="$(sha256sum "$artifact_path" | awk '{print $1}')"

signing_private="$STAGING_ROOT/secrets/v2-signing-private.der"
signing_public_raw="$STAGING_ROOT/secrets/v2-signing-public.raw"
if [ ! -f "$signing_private" ]; then
    openssl genpkey -algorithm ED25519 -outform DER -out "$signing_private"
fi
openssl pkey -inform DER -in "$signing_private" -pubout -outform DER 2>/dev/null |
    tail -c 32 >"$signing_public_raw"
chmod 0600 "$signing_private" "$signing_public_raw"
signing_private_b64="$(openssl base64 -A -in "$signing_private")"
signing_public_b64url="$(base64url_file "$signing_public_raw")"

approval_private="$STAGING_ROOT/secrets/admin-approval-private.pem"
approval_public_raw="$STAGING_ROOT/secrets/admin-approval-public.raw"
if [ ! -f "$approval_private" ]; then
    openssl genpkey -algorithm ED25519 -out "$approval_private"
fi
openssl pkey -in "$approval_private" -pubout -outform DER 2>/dev/null |
    tail -c 32 >"$approval_public_raw"
chmod 0600 "$approval_private" "$approval_public_raw"
approval_public_b64url="$(base64url_file "$approval_public_raw")"

if [ ! -f "$GENERATED_SECRETS" ]; then
    {
        printf 'V2_REDIS_PASSWORD=%s\n' "$(openssl rand -hex 32)"
        printf 'BACKEND_SESSION_SECRET=%s\n' "$(random_hex)"
        printf 'SESSION_ENCRYPTION_KEY=%s\n' "$(random_b64)"
        printf 'LOADER_GATEWAY_ADMIN_KEY=%s\n' "$(random_hex)"
        printf 'LOADER_GATEWAY_ADMIN_SIGNING_KEY=%s\n' "$(random_hex)"
        printf 'LOADER_MANIFEST_SIGNING_KEY=%s\n' "$(random_hex)"
        printf 'LOG_MONITOR_HASH_KEY=%s\n' "$(random_hex)"
    } >"$GENERATED_SECRETS"
    chmod 0600 "$GENERATED_SECRETS"
fi

# This file contains only generated values with a restricted character set.
# shellcheck disable=SC1090
. "$GENERATED_SECRETS"

[ -n "${V2_REDIS_PASSWORD:-}" ] ||
    fail "V2_REDIS_PASSWORD is missing from $GENERATED_SECRETS"
[ -n "${BACKEND_SESSION_SECRET:-}" ] ||
    fail "BACKEND_SESSION_SECRET is missing from $GENERATED_SECRETS"
[ -n "${SESSION_ENCRYPTION_KEY:-}" ] ||
    fail "SESSION_ENCRYPTION_KEY is missing from $GENERATED_SECRETS"
[ -n "${LOADER_GATEWAY_ADMIN_KEY:-}" ] ||
    fail "LOADER_GATEWAY_ADMIN_KEY is missing from $GENERATED_SECRETS"
[ -n "${LOADER_GATEWAY_ADMIN_SIGNING_KEY:-}" ] ||
    fail "LOADER_GATEWAY_ADMIN_SIGNING_KEY is missing from $GENERATED_SECRETS"
[ -n "${LOADER_MANIFEST_SIGNING_KEY:-}" ] ||
    fail "LOADER_MANIFEST_SIGNING_KEY is missing from $GENERATED_SECRETS"
[ -n "${LOG_MONITOR_HASH_KEY:-}" ] ||
    fail "LOG_MONITOR_HASH_KEY is missing from $GENERATED_SECRETS"

{
    printf 'V1_DOCKER_NETWORK=%s\n' "$v1_network"
    printf 'V2_REDIS_PASSWORD=%s\n' "$V2_REDIS_PASSWORD"
} >"$COMPOSE_ENV"
chmod 0600 "$COMPOSE_ENV"

{
    printf 'NODE_ENV=development\n'
    printf 'PORT=3000\n'
    printf 'RAGEAUTH_BASE_URL=http://authgate-backend:8000/api/integration\n'
    printf 'RAGEAUTH_HEALTH_URL=http://authgate-backend:8000/health\n'
    printf 'RAGEAUTH_API_KEY=%s\n' "$api_key"
    printf 'RAGEAUTH_API_SECRET=%s\n' "$api_secret"
    printf 'RAGEAUTH_APPLICATION_ID=%s\n' "$APPLICATION_ID"
    printf 'RAGEAUTH_REQUEST_SIGNING_KEY=%s\n' "$request_signing_key"
    printf 'RAGEAUTH_RESPONSE_SIGNING_KEY=%s\n' "$response_signing_key"
    printf 'RAGEAUTH_RESPONSE_SIGNATURE_WINDOW_SECONDS=30\n'
    printf 'RAGEAUTH_HOST_HEADER=%s\n' "$host_header"
    printf 'RAGEAUTH_REQUEST_TIMEOUT_MS=8000\n'
    printf 'RAGEAUTH_MAX_RESPONSE_BYTES=65536\n'
    printf 'TRUSTED_PROXY_CIDRS=%s\n' "$v1_subnet"
    printf 'BACKEND_SESSION_SECRET=%s\n' "$BACKEND_SESSION_SECRET"
    printf 'SESSION_ENCRYPTION_KEY=%s\n' "$SESSION_ENCRYPTION_KEY"
    printf 'LOADER_GATEWAY_ADMIN_KEY=%s\n' "$LOADER_GATEWAY_ADMIN_KEY"
    printf 'LOADER_GATEWAY_ADMIN_SIGNING_KEY=%s\n' "$LOADER_GATEWAY_ADMIN_SIGNING_KEY"
    printf 'LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL=%s\n' "$approval_public_b64url"
    printf 'REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS=true\n'
    printf 'REDIS_URL=redis://:%s@redis:6379/0\n' "$V2_REDIS_PASSWORD"
    printf 'LOADER_STATUS_REDIS_URL=redis://:%s@redis:6379/1\n' "$V2_REDIS_PASSWORD"
    printf 'SECURITY_EVENTS_REDIS_URL=redis://:%s@redis:6379/2\n' "$V2_REDIS_PASSWORD"
    printf 'LOG_MONITOR_CONFIG_REDIS_URL=\n'
    printf 'LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64=\n'
    printf 'ALLOWED_LOADER_VERSIONS=%s\n' "$LOADER_VERSION"
    printf 'SESSION_TTL_SECONDS=300\n'
    printf 'MAX_CONCURRENT_SESSIONS_PER_USER=2\n'
    printf 'SESSION_PROOF_WINDOW_SECONDS=120\n'
    printf 'PRESENCE_HEARTBEAT_SECONDS=20\n'
    printf 'LOADER_MANIFEST_SIGNING_KEY=%s\n' "$LOADER_MANIFEST_SIGNING_KEY"
    printf 'SECURITY_EVENTS_RETENTION=1000\n'
    printf 'SECURITY_AUDIT_LOG_PATH=/var/log/rageauth-v2/security-audit.log\n'
    printf 'SECURITY_AUDIT_LOG_REQUIRED=true\n'
    printf 'SECURITY_AUDIT_LOG_INCLUDE_IP=false\n'
    printf 'SECURITY_AUDIT_LOG_QUEUE_LIMIT=10000\n'
    printf 'SECURITY_AUDIT_LOG_MAX_BYTES=67108864\n'
    printf 'SECURITY_AUDIT_LOG_MAX_FILES=7\n'
    printf 'OPERATIONAL_AUDIT_ENABLED=true\n'
    printf 'OPERATIONAL_AUDIT_REQUESTS=true\n'
    printf 'OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS=false\n'
    printf 'LOG_MONITOR_DISCORD_WEBHOOK_URL=\n'
    printf 'LOG_MONITOR_HASH_KEY=%s\n' "$LOG_MONITOR_HASH_KEY"
    printf 'LOG_MONITOR_SERVICE_NAME=rageauth-v2-staging-gateway\n'
    printf 'LOG_MONITOR_INCLUDE_IP=false\n'
    printf 'GLOBAL_IP_RATE_LIMIT=1000\n'
    printf 'LOGIN_IP_RATE_LIMIT=12\n'
    printf 'LOGIN_HWID_RATE_LIMIT=5\n'
    printf 'LOADER_STATUS_RATE_LIMIT=120\n'
    printf 'SESSION_RATE_LIMIT=90\n'
    printf 'ARTIFACT_RATE_LIMIT=300\n'
    printf 'ADMIN_RATE_LIMIT=30\n'
    printf 'ADMIN_SIGNATURE_WINDOW_SECONDS=30\n'
    printf 'REQUIRE_SIGNED_ADMIN_REQUESTS=true\n'
    printf 'TRUSTED_CLIENT_MODE=off\n'
    printf 'TRUSTED_CLIENT_FINGERPRINTS=\n'
    printf 'TRUSTED_CLIENT_PROXY_SECRET=\n'
    printf 'REQUIRE_ENCRYPTED_SESSION_PAYLOADS=true\n'
    printf 'RECHECK_RAGEAUTH_ON_PROTECTED_ACTION=true\n'
    printf 'INTERNAL_SERVICE_REQUIRE_MTLS=false\n'
    printf 'V2_ENABLED=true\n'
    printf 'V2_LEGACY_IDENTITY_UPGRADE_ENABLED=false\n'
    printf 'LEGACY_PROTOCOL_ENABLED=false\n'
    printf 'V2_APPLICATION_ID=%s\n' "$APPLICATION_ID"
    printf 'V2_SIGNING_KEY_ID=rc4-staging-20260731\n'
    printf 'V2_SIGNING_PROVIDER=local\n'
    printf 'V2_SIGNING_PRIVATE_KEY_B64=%s\n' "$signing_private_b64"
    printf 'V2_SIGNING_PUBLIC_KEY_B64URL=\n'
    printf 'V2_DEVICE_ATTESTATION_MODE=off\n'
    printf 'V2_ATTESTATION_VERDICT_VERSION=1\n'
    printf 'V2_ATTESTATION_POLICY_ID=rageauth-device-policy-v1\n'
    printf 'V2_REJECT_SOFTWARE_DEVICE_KEYS=false\n'
    printf 'V2_HARDWARE_INVENTORY_MODE=off\n'
    printf 'V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64=\n'
    printf 'V2_ARTIFACT_ID=rc4-staging-artifact\n'
    printf 'V2_ARTIFACT_SHA256=%s\n' "$artifact_sha256"
    printf 'V2_ARTIFACT_PATH=/opt/rageauth-v2/artifacts/staging-artifact.txt\n'
    printf 'V2_ARTIFACT_MAX_BYTES=1048576\n'
    printf 'V2_ARTIFACT_CHUNK_BYTES=65536\n'
    printf 'V2_ARTIFACT_DOWNLOAD_TTL_SECONDS=120\n'
    printf 'V2_ARTIFACT_TICKET_TTL_SECONDS=20\n'
    printf 'V2_LOGIN_CHALLENGE_TTL_SECONDS=30\n'
    printf 'V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS=90\n'
    printf 'V2_LOGIN_CHALLENGE_RATE_LIMIT=30\n'
    printf 'V2_REQUIRE_FIRMWARE_ANCHOR=false\n'
} >"$GATEWAY_ENV"
chmod 0600 "$GATEWAY_ENV"

{
    printf 'RAGEAUTH_V2_ENVIRONMENT=restricted-staging\n'
    printf 'RAGEAUTH_V2_BASE_URL=%s\n' "$PUBLIC_BASE_URL"
    printf 'RAGEAUTH_V2_APPLICATION_ID=%s\n' "$APPLICATION_ID"
    printf 'RAGEAUTH_V2_LOADER_VERSION=%s\n' "$LOADER_VERSION"
    printf 'RAGEAUTH_V2_SIGNING_KEY_ID=rc4-staging-20260731\n'
    printf 'RAGEAUTH_V2_SIGNING_PUBLIC_KEY_B64URL=%s\n' "$signing_public_b64url"
} >"$PUBLIC_CONFIG"
chmod 0644 "$PUBLIC_CONFIG"

cd "$STAGING_ROOT"
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    config --quiet
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    build --pull gateway
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    up -d

printf 'V2 staging containers started. No public route was changed.\n'
printf 'Public SDK metadata: %s\n' "$PUBLIC_CONFIG"
if [ -z "$response_signing_key" ]; then
    printf 'WARNING: the V1 environment has no response-signing key; core-response verification is disabled for this staging instance.\n'
fi
