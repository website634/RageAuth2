#!/bin/sh
set -eu
umask 077

PRODUCTION_ROOT="${PRODUCTION_ROOT:-/opt/rageauth-v2-production}"
COMPOSE_FILE="$PRODUCTION_ROOT/docker-compose.v2-production.yml"
COMPOSE_ENV="$PRODUCTION_ROOT/.env.compose"
GATEWAY_ENV="$PRODUCTION_ROOT/config/gateway.env"
ADAPTER_ENV="$PRODUCTION_ROOT/config/core-adapter.env"
VERIFY_IMAGE="$PRODUCTION_ROOT/verify-production-image.sh"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 ||
        fail "Required command is missing: $1"
}

read_env_value() {
    file="$1"
    key="$2"
    awk -v key="$key" '
        index($0, key "=") == 1 {
            value = substr($0, length(key) + 2)
        }
        END {
            gsub(/\r$/, "", value)
            print value
        }
    ' "$file"
}

require_absolute_directory() {
    name="$1"
    value="$2"
    case "$value" in
        /*) ;;
        *) fail "$name must be an absolute path" ;;
    esac
    [ -d "$value" ] || fail "$name directory does not exist: $value"
}

validate_secret_root() {
    name="$1"
    root="$2"
    [ "$(stat -c %u "$root")" = "10001" ] ||
        fail "$name must be owned by UID 10001"
    [ "$(stat -c %a "$root")" = "500" ] ||
        fail "$name must be mode 0500"
    if find "$root" -mindepth 1 -maxdepth 1 -type l | grep -q .; then
        fail "$name must not contain symbolic links"
    fi
}

validate_secret_file() {
    root="$1"
    name="$2"
    path="$root/$name"
    [ -f "$path" ] || fail "Required secret file is missing: $path"
    [ ! -L "$path" ] || fail "Secret file must not be a symbolic link: $path"
    [ "$(stat -c %u "$path")" = "10001" ] ||
        fail "Secret file must be owned by UID 10001: $path"
    [ "$(stat -c %a "$path")" = "400" ] ||
        fail "Secret file must be mode 0400: $path"
    [ -s "$path" ] || fail "Secret file is empty: $path"
}

decode_secret() {
    input="$1"
    output="$2"
    base64 --decode "$input" >"$output" ||
        fail "Secret file is not canonical base64: $input"
}

redis_identity() {
    value="$(cat "$1")"
    authority="${value#*://}"
    credentials="${authority%%@*}"
    host_and_path="${authority#*@}"
    host="${host_and_path%%/*}"
    user="${credentials%%:*}"
    printf '%s@%s' "$user" "$host"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk base64 cat cmp docker find grep openssl sha256sum stat; do
    require_command "$command"
done

[ -f "$COMPOSE_FILE" ] || fail "Missing production Compose file"
[ -f "$COMPOSE_ENV" ] || fail "Missing production Compose environment"
[ -f "$GATEWAY_ENV" ] || fail "Missing gateway production environment"
[ -f "$ADAPTER_ENV" ] || fail "Missing core-adapter production environment"
[ -x "$VERIFY_IMAGE" ] || fail "Image verifier is missing or not executable"
for file in "$COMPOSE_ENV" "$GATEWAY_ENV" "$ADAPTER_ENV"; do
    [ "$(stat -c %a "$file")" = "600" ] ||
        fail "$file must be mode 0600"
    [ "$(stat -c %U:%G "$file")" = "root:root" ] ||
        fail "$file must be owned by root:root"
done

image="$(read_env_value "$COMPOSE_ENV" V2_GATEWAY_IMAGE)"
secret_root="$(read_env_value "$COMPOSE_ENV" V2_SECRET_ROOT)"
adapter_secret_root="$(read_env_value "$COMPOSE_ENV" V2_CORE_ADAPTER_SECRET_ROOT)"
artifact_root="$(read_env_value "$COMPOSE_ENV" V2_ARTIFACT_ROOT)"
audit_a_root="$(read_env_value "$COMPOSE_ENV" V2_AUDIT_A_ROOT)"
audit_b_root="$(read_env_value "$COMPOSE_ENV" V2_AUDIT_B_ROOT)"
cosign_key="$(read_env_value "$COMPOSE_ENV" V2_COSIGN_PUBLIC_KEY)"
adapter_primary_pin="$(read_env_value "$COMPOSE_ENV" V2_CORE_ADAPTER_TLS_SPKI_SHA256_B64)"
adapter_backup_pin="$(read_env_value "$COMPOSE_ENV" V2_CORE_ADAPTER_TLS_BACKUP_SPKI_SHA256_B64)"

printf '%s' "$image" |
    grep -Eq '^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$' ||
    fail "V2_GATEWAY_IMAGE must use an immutable sha256 digest"
for pair in \
    "V2_SECRET_ROOT:$secret_root" \
    "V2_CORE_ADAPTER_SECRET_ROOT:$adapter_secret_root" \
    "V2_ARTIFACT_ROOT:$artifact_root" \
    "V2_AUDIT_A_ROOT:$audit_a_root" \
    "V2_AUDIT_B_ROOT:$audit_b_root"
do
    require_absolute_directory "${pair%%:*}" "${pair#*:}"
done
case "$cosign_key" in
    /*) ;;
    *) fail "V2_COSIGN_PUBLIC_KEY must be an absolute path" ;;
esac
validate_secret_root V2_SECRET_ROOT "$secret_root"
validate_secret_root V2_CORE_ADAPTER_SECRET_ROOT "$adapter_secret_root"

gateway_secrets='
RAGEAUTH_API_KEY
RAGEAUTH_API_SECRET
RAGEAUTH_REQUEST_SIGNING_KEY
RAGEAUTH_RESPONSE_SIGNING_KEY
BACKEND_SESSION_SECRET
SESSION_ENCRYPTION_KEY
LOADER_GATEWAY_ADMIN_KEY
LOADER_GATEWAY_ADMIN_SIGNING_KEY
REDIS_URL
REDIS_CA_B64
LOADER_MANIFEST_SIGNING_KEY
LOG_MONITOR_HASH_KEY
INTERNAL_SERVICE_CLIENT_CERT_B64
INTERNAL_SERVICE_CLIENT_KEY_B64
INTERNAL_SERVICE_CA_B64
V2_SIGNING_SERVICE_SHARED_KEY_B64
V2_ATTESTATION_SHARED_KEY_B64
REMOTE_AUDIT_SHARED_KEY_B64
'
for name in $gateway_secrets; do
    validate_secret_file "$secret_root" "$name"
    expected="${name}_FILE=/run/rageauth-secrets/$name"
    grep -Fqx "$expected" "$GATEWAY_ENV" ||
        fail "gateway.env does not use the expected file path for $name"
    if grep -Eq "^${name}=" "$GATEWAY_ENV"; then
        fail "gateway.env contains inline secret material for $name"
    fi
done

adapter_secrets='
CORE_ADAPTER_INBOUND_API_KEY
CORE_ADAPTER_INBOUND_API_SECRET
CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64
CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64
CORE_ADAPTER_SERVER_CERT_B64
CORE_ADAPTER_SERVER_KEY_B64
CORE_ADAPTER_CLIENT_CA_B64
CORE_ADAPTER_REDIS_URL
CORE_ADAPTER_REDIS_CA_B64
CORE_ADAPTER_SESSION_INDEX_KEY_B64
CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64
CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64
CORE_ADAPTER_UPSTREAM_API_KEY
CORE_ADAPTER_UPSTREAM_API_SECRET
CORE_ADAPTER_UPSTREAM_REQUEST_SIGNING_KEY_B64
'
for name in $adapter_secrets; do
    validate_secret_file "$adapter_secret_root" "$name"
    expected="${name}_FILE=/run/rageauth-core-adapter-secrets/$name"
    grep -Fqx "$expected" "$ADAPTER_ENV" ||
        fail "core-adapter.env does not use the expected file path for $name"
    if grep -Eq "^${name}=" "$ADAPTER_ENV"; then
        fail "core-adapter.env contains inline secret material for $name"
    fi
done
for name in \
    CORE_ADAPTER_UPSTREAM_RESPONSE_SIGNING_KEY_B64 \
    CORE_ADAPTER_UPSTREAM_CA_B64
do
    configured_file="$(read_env_value "$ADAPTER_ENV" "${name}_FILE")"
    [ -z "$configured_file" ] && continue
    expected="/run/rageauth-core-adapter-secrets/$name"
    [ "$configured_file" = "$expected" ] ||
        fail "core-adapter.env uses an unexpected file path for $name"
    validate_secret_file "$adapter_secret_root" "$name"
    if grep -Eq "^${name}=" "$ADAPTER_ENV"; then
        fail "core-adapter.env contains inline secret material for $name"
    fi
done

grep -Fqx 'NODE_ENV=production' "$GATEWAY_ENV" ||
    fail "gateway.env must set NODE_ENV=production"
grep -Fqx 'REQUIRE_FILE_BACKED_SECRETS=true' "$GATEWAY_ENV" ||
    fail "gateway.env must require file-backed secrets"
grep -Fqx 'INTERNAL_SERVICE_REQUIRE_MTLS=true' "$GATEWAY_ENV" ||
    fail "gateway.env must require mTLS for the core adapter"
grep -Fqx 'NODE_ENV=production' "$ADAPTER_ENV" ||
    fail "core-adapter.env must set NODE_ENV=production"
grep -Fqx 'CORE_ADAPTER_REQUIRE_FILE_BACKED_SECRETS=true' "$ADAPTER_ENV" ||
    fail "core-adapter.env must require file-backed secrets"
for file in "$COMPOSE_ENV" "$GATEWAY_ENV" "$ADAPTER_ENV"; do
    if grep -Eiq 'REPLACE_WITH|example\.invalid|00000000-0000-4000-8000-000000000000' "$file"; then
        fail "$file still contains a production placeholder"
    fi
done

gateway_primary_pin="$(read_env_value "$GATEWAY_ENV" RAGEAUTH_TLS_SPKI_SHA256_B64)"
gateway_backup_pin="$(read_env_value "$GATEWAY_ENV" RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64)"
[ "$gateway_primary_pin" = "$adapter_primary_pin" ] ||
    fail "Gateway and Compose primary adapter TLS pins differ"
[ "$gateway_backup_pin" = "$adapter_backup_pin" ] ||
    fail "Gateway and Compose backup adapter TLS pins differ"
[ "$adapter_primary_pin" != "$adapter_backup_pin" ] ||
    fail "Primary and backup adapter TLS pins must be distinct"

cmp -s \
    "$secret_root/RAGEAUTH_API_KEY" \
    "$adapter_secret_root/CORE_ADAPTER_INBOUND_API_KEY" ||
    fail "Gateway and adapter inbound API keys do not match"
cmp -s \
    "$secret_root/RAGEAUTH_API_SECRET" \
    "$adapter_secret_root/CORE_ADAPTER_INBOUND_API_SECRET" ||
    fail "Gateway and adapter inbound API secrets do not match"
cmp -s \
    "$secret_root/RAGEAUTH_REQUEST_SIGNING_KEY" \
    "$adapter_secret_root/CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64" ||
    fail "Gateway and adapter request-signing keys do not match"
cmp -s \
    "$secret_root/RAGEAUTH_RESPONSE_SIGNING_KEY" \
    "$adapter_secret_root/CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64" ||
    fail "Gateway and adapter response-signing keys do not match"
cmp -s "$secret_root/REDIS_URL" "$adapter_secret_root/CORE_ADAPTER_REDIS_URL" &&
    fail "Gateway and core adapter must not reuse the same Redis ACL identity"
gateway_redis_identity="$(redis_identity "$secret_root/REDIS_URL")"
adapter_redis_identity="$(
    redis_identity "$adapter_secret_root/CORE_ADAPTER_REDIS_URL"
)"
[ "$gateway_redis_identity" != "$adapter_redis_identity" ] ||
    fail "Gateway and core adapter must use different Redis ACL users"

gateway_session_ttl="$(read_env_value "$GATEWAY_ENV" SESSION_TTL_SECONDS)"
gateway_rotation_ttl="$(
    read_env_value "$GATEWAY_ENV" V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS
)"
adapter_session_ttl="$(
    read_env_value "$ADAPTER_ENV" CORE_ADAPTER_SESSION_TTL_SECONDS
)"
adapter_rotation_ttl="$(
    read_env_value "$ADAPTER_ENV" CORE_ADAPTER_ROTATION_RECOVERY_TTL_SECONDS
)"
for pair in \
    "SESSION_TTL_SECONDS:$gateway_session_ttl" \
    "V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS:$gateway_rotation_ttl" \
    "CORE_ADAPTER_SESSION_TTL_SECONDS:$adapter_session_ttl" \
    "CORE_ADAPTER_ROTATION_RECOVERY_TTL_SECONDS:$adapter_rotation_ttl"
do
    printf '%s' "${pair#*:}" | grep -Eq '^[1-9][0-9]*$' ||
        fail "${pair%%:*} must be explicitly configured as a positive integer"
done
[ "$adapter_session_ttl" -ge $((gateway_session_ttl * 2)) ] ||
    fail "Core-adapter session TTL must be at least twice the gateway session TTL"
[ "$adapter_rotation_ttl" -ge $((gateway_rotation_ttl + 30)) ] ||
    fail "Core-adapter rotation recovery TTL is shorter than the gateway recovery window"

for root in "$audit_a_root" "$audit_b_root"; do
    [ "$(stat -c %u "$root")" = "10001" ] ||
        fail "Audit directory must be owned by UID 10001: $root"
    [ "$(stat -c %a "$root")" = "750" ] ||
        fail "Audit directory must be mode 0750: $root"
done
[ "$(stat -c %u "$artifact_root")" = "10001" ] ||
    fail "Artifact directory must be owned by UID 10001"

temporary_root="$(mktemp -d)"
trap 'rm -rf "$temporary_root"' EXIT HUP INT TERM
decode_secret \
    "$adapter_secret_root/CORE_ADAPTER_SERVER_CERT_B64" \
    "$temporary_root/adapter-server.pem"
decode_secret \
    "$adapter_secret_root/CORE_ADAPTER_SERVER_KEY_B64" \
    "$temporary_root/adapter-server-key.pem"
decode_secret \
    "$adapter_secret_root/CORE_ADAPTER_CLIENT_CA_B64" \
    "$temporary_root/adapter-client-ca.pem"
decode_secret \
    "$secret_root/INTERNAL_SERVICE_CLIENT_CERT_B64" \
    "$temporary_root/gateway-client.pem"
decode_secret \
    "$secret_root/INTERNAL_SERVICE_CLIENT_KEY_B64" \
    "$temporary_root/gateway-client-key.pem"
decode_secret \
    "$secret_root/INTERNAL_SERVICE_CA_B64" \
    "$temporary_root/gateway-trust-ca.pem"

openssl x509 -in "$temporary_root/adapter-server.pem" -pubkey -noout \
    >"$temporary_root/adapter-server-pub.pem"
openssl pkey -in "$temporary_root/adapter-server-key.pem" -pubout \
    >"$temporary_root/adapter-server-key-pub.pem"
cmp -s \
    "$temporary_root/adapter-server-pub.pem" \
    "$temporary_root/adapter-server-key-pub.pem" ||
    fail "Core-adapter server certificate and private key do not match"
openssl x509 -in "$temporary_root/gateway-client.pem" -pubkey -noout \
    >"$temporary_root/gateway-client-pub.pem"
openssl pkey -in "$temporary_root/gateway-client-key.pem" -pubout \
    >"$temporary_root/gateway-client-key-pub.pem"
cmp -s \
    "$temporary_root/gateway-client-pub.pem" \
    "$temporary_root/gateway-client-key-pub.pem" ||
    fail "Gateway client certificate and private key do not match"
openssl verify \
    -CAfile "$temporary_root/adapter-client-ca.pem" \
    "$temporary_root/gateway-client.pem" >/dev/null ||
    fail "Gateway client certificate is not trusted by the adapter CA"
openssl verify \
    -CAfile "$temporary_root/gateway-trust-ca.pem" \
    "$temporary_root/adapter-server.pem" >/dev/null ||
    fail "Core-adapter server certificate is not trusted by the gateway CA bundle"
openssl x509 -checkend 2592000 -noout \
    -in "$temporary_root/adapter-server.pem" ||
    fail "Core-adapter server certificate expires within 30 days"
openssl x509 -checkend 2592000 -noout \
    -in "$temporary_root/gateway-client.pem" ||
    fail "Gateway client certificate expires within 30 days"
openssl x509 -text -noout -in "$temporary_root/adapter-server.pem" |
    grep -Fq 'TLS Web Server Authentication' ||
    fail "Core-adapter certificate is missing serverAuth EKU"
openssl x509 -text -noout -in "$temporary_root/adapter-server.pem" |
    grep -Fq 'DNS:core-adapter-a' ||
    fail "Core-adapter certificate SAN is missing core-adapter-a"
openssl x509 -text -noout -in "$temporary_root/adapter-server.pem" |
    grep -Fq 'DNS:core-adapter-b' ||
    fail "Core-adapter certificate SAN is missing core-adapter-b"
openssl x509 -text -noout -in "$temporary_root/gateway-client.pem" |
    grep -Fq 'TLS Web Client Authentication' ||
    fail "Gateway certificate is missing clientAuth EKU"

openssl x509 -in "$temporary_root/adapter-server.pem" -pubkey -noout \
    >"$temporary_root/adapter-spki.pem"
openssl pkey -pubin -in "$temporary_root/adapter-spki.pem" -outform DER \
    -out "$temporary_root/adapter-spki.der"
openssl dgst -sha256 -binary \
    -out "$temporary_root/adapter-spki.sha256" \
    "$temporary_root/adapter-spki.der"
actual_adapter_pin="$(base64 -w 0 "$temporary_root/adapter-spki.sha256")"
[ "$actual_adapter_pin" = "$adapter_primary_pin" ] ||
    fail "Primary adapter TLS pin does not match the active server certificate"

openssl x509 -in "$temporary_root/gateway-client.pem" -outform DER \
    -out "$temporary_root/gateway-client.der"
gateway_fingerprint="$(
    sha256sum "$temporary_root/gateway-client.der" | awk '{print $1}'
)"
allowed_fingerprints="$(
    read_env_value "$ADAPTER_ENV" CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256 |
        tr '[:upper:]' '[:lower:]' |
        tr -d ': '
)"
printf ',%s,' "$allowed_fingerprints" |
    grep -Fq ",$gateway_fingerprint," ||
    fail "Adapter client-certificate allowlist does not include the gateway certificate"

"$VERIFY_IMAGE" "$image" "$cosign_key"
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    config --quiet

image_user="$(docker image inspect --format '{{.Config.User}}' "$image")"
[ "$image_user" = "10001:10001" ] ||
    fail "V2 image must run as 10001:10001"

docker run --rm \
    --network none \
    --read-only \
    --user 10001:10001 \
    --env-file "$GATEWAY_ENV" \
    -e SECURITY_AUDIT_LOG_PATH=/tmp/preflight-audit.log \
    -e LOG_MONITOR_SERVICE_NAME=rageauth-v2-production-preflight \
    -v "$secret_root:/run/rageauth-secrets:ro" \
    --entrypoint node \
    "$image" \
    -e "import('./dist/config/env.js').then(()=>console.log('GATEWAY_CONFIG_OK'))"

docker run --rm \
    --network none \
    --read-only \
    --user 10001:10001 \
    --env-file "$ADAPTER_ENV" \
    -v "$adapter_secret_root:/run/rageauth-core-adapter-secrets:ro" \
    --entrypoint node \
    "$image" \
    -e "import('./dist/coreAdapter/config.js').then(m=>m.loadCoreAdapterConfig()).then(()=>console.log('ADAPTER_CONFIG_OK'))"

rm -rf "$temporary_root"
trap - EXIT HUP INT TERM
printf 'Production preflight passed. No V1 service was changed.\n'
