#!/bin/sh
set -eu
umask 077

ROOT="${SINGLE_HOST_ROOT:-/opt/rageauth-v2-single-host}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
COMPOSE_FILE="$ROOT/docker-compose.v2-single-host.yml"
COMPOSE_ENV="$ROOT/.env.compose"
GATEWAY_ENV="$ROOT/config/gateway.env"
ADAPTER_ENV="$ROOT/config/core-adapter.env"
SIGNER_ENV="$ROOT/config/signer.env"
AUDIT_ENV="$ROOT/config/audit.env"
PUBLIC_SDK_CONFIG="$ROOT/public-sdk-config.env"
PROVISION_RECORD="$ROOT/.provisioned"
VERIFY_IMAGE="$ROOT/verify-v2-single-host-image.sh"
DOCKERFILE_POLICY="$ROOT/validate-v2-dockerfile-base-pins.sh"
SOURCE_ROOT="${V2_SOURCE_ROOT:-/srv/rageauth-v2/source}"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
V1_ENV="$V1_ROOT/.env"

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
        END { gsub(/\r$/, "", value); print value }
    ' "$file"
}

validate_file() {
    path="$1"
    owner="$2"
    mode="$3"
    [ -f "$path" ] && [ ! -L "$path" ] ||
        fail "Required regular file is missing: $path"
    [ "$(stat -c %u:%g "$path")" = "$owner" ] ||
        fail "Unexpected owner for $path"
    [ "$(stat -c %a "$path")" = "$mode" ] ||
        fail "Unexpected mode for $path"
    [ -s "$path" ] || fail "Required file is empty: $path"
}

validate_directory() {
    path="$1"
    owner="$2"
    mode="$3"
    [ -d "$path" ] && [ ! -L "$path" ] ||
        fail "Required directory is missing: $path"
    [ "$(stat -c %u:%g "$path")" = "$owner" ] ||
        fail "Unexpected owner for $path"
    [ "$(stat -c %a "$path")" = "$mode" ] ||
        fail "Unexpected mode for $path"
    find "$path" -mindepth 1 -maxdepth 1 -type l | grep -q . &&
        fail "Symbolic links are forbidden in $path"
    return 0
}

validate_secret_contract() {
    env_file="$1"
    root="$2"
    container_root="$3"
    shift 3
    for name in "$@"; do
        validate_file "$root/$name" 10001:10001 400
        grep -Fqx "${name}_FILE=$container_root/$name" "$env_file" ||
            fail "$env_file does not use the expected file for $name"
        ! grep -Eq "^${name}=" "$env_file" ||
            fail "$env_file contains inline secret material for $name"
    done
}

spki_pin() {
    openssl x509 -in "$1" -pubkey -noout 2>/dev/null |
        openssl pkey -pubin -outform DER 2>/dev/null |
        openssl dgst -sha256 -binary |
        openssl base64 -A
}

fingerprint() {
    openssl x509 -in "$1" -outform DER 2>/dev/null |
        sha256sum | awk '{print $1}'
}

check_key_pair() {
    certificate="$1"
    key="$2"
    label="$3"
    openssl x509 -in "$certificate" -pubkey -noout >"$TEMP_ROOT/left.pub"
    openssl pkey -in "$key" -pubout >"$TEMP_ROOT/right.pub"
    cmp -s "$TEMP_ROOT/left.pub" "$TEMP_ROOT/right.pub" ||
        fail "$label certificate and key do not match"
}

check_http_200() {
    label="$1"
    url="$2"
    code="$(
        curl --silent --show-error --output /dev/null \
            --write-out '%{http_code}' --connect-timeout 5 --max-time 15 "$url"
    )"
    [ "$code" = "200" ] || fail "$label returned HTTP $code"
}

check_v1_service() {
    service="$1"
    container="$(
        docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q "$service"
    )"
    [ -n "$container" ] || fail "V1 service is missing: $service"
    state="$(
        docker inspect --format \
            '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
            "$container"
    )"
    [ "$state" = healthy ] || [ "$state" = running ] ||
        fail "V1 service $service is $state"
}

for command in awk base64 cmp curl df docker find grep openssl python3 readlink sed sha256sum stat tail timedatectl tr wc; do
    require_command "$command"
done
[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for file in \
    "$COMPOSE_FILE" "$COMPOSE_ENV" \
    "$GATEWAY_ENV" "$ADAPTER_ENV" "$SIGNER_ENV" "$AUDIT_ENV" \
    "$PUBLIC_SDK_CONFIG" "$PROVISION_RECORD" \
    "$V1_COMPOSE" "$V1_ENV"
do
    [ -f "$file" ] || fail "Required file is missing: $file"
done
validate_file "$PUBLIC_SDK_CONFIG" 0:0 644
validate_file "$PROVISION_RECORD" 0:0 600
[ -x "$VERIFY_IMAGE" ] || fail "Image verifier is missing or not executable"
[ -x "$DOCKERFILE_POLICY" ] || fail "Dockerfile base-image policy is missing or not executable"
[ -f "$SOURCE_ROOT/gateway/Dockerfile" ] || fail "Gateway Dockerfile is missing"
[ -f "$SOURCE_ROOT/sdk/CMakeLists.txt" ] || fail "C++ SDK CMake project is missing"
[ -f "$SOURCE_ROOT/sdk/rageauth_loader_gateway_v2.hpp" ] || fail "C++ SDK header is missing"
[ -f "$SOURCE_ROOT/sdk/scripts/build-production.ps1" ] ||
    fail "C++ SDK production build script is missing"
"$DOCKERFILE_POLICY" "$SOURCE_ROOT/gateway/Dockerfile" ||
    fail "Gateway Dockerfile violates the base-image policy"
for file in "$COMPOSE_ENV" "$GATEWAY_ENV" "$ADAPTER_ENV" "$SIGNER_ENV" "$AUDIT_ENV"; do
    [ "$(stat -c %U:%G "$file")" = root:root ] ||
        fail "$file must be owned by root:root"
    [ "$(stat -c %a "$file")" = 600 ] ||
        fail "$file must be mode 0600"
    ! grep -Eiq 'REPLACE_WITH|UNPROVISIONED|example\.invalid|00000000-0000-4000-8000-000000000000' "$file" ||
        fail "$file contains a placeholder"
done

available_memory_kib="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
[ -n "$available_memory_kib" ] && [ "$available_memory_kib" -ge 1048576 ] ||
    fail "At least 1 GiB of available memory is required before rollout"
available_disk_kib="$(df -Pk "$ROOT" | awk 'NR == 2 {print $4}')"
[ -n "$available_disk_kib" ] && [ "$available_disk_kib" -ge 5242880 ] ||
    fail "At least 5 GiB of free disk is required before rollout"
ntp_synchronized="$(
    timedatectl show -p NTPSynchronized --value 2>/dev/null |
        tr '[:upper:]' '[:lower:]'
)"
case "$ntp_synchronized" in
    true|yes) ;;
    *) fail "Host time is not synchronized" ;;
esac

gateway_root="$(read_env_value "$COMPOSE_ENV" V2_GATEWAY_SECRET_ROOT)"
adapter_root="$(read_env_value "$COMPOSE_ENV" V2_CORE_ADAPTER_SECRET_ROOT)"
signer_root="$(read_env_value "$COMPOSE_ENV" V2_SIGNER_SECRET_ROOT)"
audit_root="$(read_env_value "$COMPOSE_ENV" V2_AUDIT_SECRET_ROOT)"
artifact_root="$(read_env_value "$COMPOSE_ENV" V2_ARTIFACT_ROOT)"
local_audit_a="$(read_env_value "$COMPOSE_ENV" V2_LOCAL_AUDIT_A_ROOT)"
local_audit_b="$(read_env_value "$COMPOSE_ENV" V2_LOCAL_AUDIT_B_ROOT)"
remote_audit="$(read_env_value "$COMPOSE_ENV" V2_REMOTE_AUDIT_ROOT)"
redis_config="$(read_env_value "$COMPOSE_ENV" V2_REDIS_CONFIG_ROOT)"
redis_data="$(read_env_value "$COMPOSE_ENV" V2_REDIS_DATA_ROOT)"
edge_config="$(read_env_value "$COMPOSE_ENV" V2_EDGE_CONFIG_FILE)"
edge_root="$(read_env_value "$COMPOSE_ENV" V2_EDGE_SECRET_ROOT)"
bridge_config="$(read_env_value "$COMPOSE_ENV" V2_V1_BRIDGE_CONFIG_FILE)"
bridge_root="$(read_env_value "$COMPOSE_ENV" V2_V1_BRIDGE_SECRET_ROOT)"
v1_core_network="$(read_env_value "$COMPOSE_ENV" V1_CORE_NETWORK)"
validate_directory "$gateway_root" 10001:10001 500
validate_directory "$adapter_root" 10001:10001 500
validate_directory "$signer_root" 10001:10001 500
validate_directory "$audit_root" 10001:10001 500
validate_directory "$artifact_root" 10001:10001 750
validate_directory "$local_audit_a" 10001:10001 750
validate_directory "$local_audit_b" 10001:10001 750
validate_directory "$remote_audit" 10001:10001 750
validate_directory "$redis_config" 999:999 500
validate_directory "$redis_data" 999:999 700
validate_directory "$edge_root" 101:101 500
validate_directory "$bridge_root" 101:101 500
validate_file "$artifact_root/loader.bin" 10001:10001 440
validate_file "$edge_config" 0:0 444
validate_file "$edge_root/server.pem" 101:101 400
validate_file "$edge_root/server.key" 101:101 400
validate_file "$bridge_config" 0:0 444
validate_file "$bridge_root/server.pem" 101:101 400
validate_file "$bridge_root/server.key" 101:101 400
printf '%s' "$v1_core_network" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$' ||
    fail "V1 core network name is invalid"
docker network inspect "$v1_core_network" >/dev/null 2>&1 ||
    fail "V1 core network is unavailable"
[ "$v1_core_network" = "$(read_env_value "$PROVISION_RECORD" v1_core_network)" ] ||
    fail "V1 core network differs from the provisioned network"

validate_secret_contract "$GATEWAY_ENV" "$gateway_root" /run/rageauth-secrets \
    RAGEAUTH_API_KEY RAGEAUTH_API_SECRET RAGEAUTH_REQUEST_SIGNING_KEY \
    RAGEAUTH_RESPONSE_SIGNING_KEY BACKEND_SESSION_SECRET SESSION_ENCRYPTION_KEY \
    LOADER_GATEWAY_ADMIN_KEY LOADER_GATEWAY_ADMIN_SIGNING_KEY REDIS_URL \
    REDIS_CA_B64 LOADER_MANIFEST_SIGNING_KEY LOG_MONITOR_HASH_KEY \
    INTERNAL_SERVICE_CLIENT_CERT_B64 INTERNAL_SERVICE_CLIENT_KEY_B64 \
    INTERNAL_SERVICE_CA_B64 V2_SIGNING_SERVICE_SHARED_KEY_B64 \
    REMOTE_AUDIT_SHARED_KEY_B64 V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64
validate_secret_contract "$ADAPTER_ENV" "$adapter_root" /run/rageauth-core-adapter-secrets \
    CORE_ADAPTER_INBOUND_API_KEY CORE_ADAPTER_INBOUND_API_SECRET \
    CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64 \
    CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64 CORE_ADAPTER_SERVER_CERT_B64 \
    CORE_ADAPTER_SERVER_KEY_B64 CORE_ADAPTER_CLIENT_CA_B64 \
    CORE_ADAPTER_REDIS_URL CORE_ADAPTER_REDIS_CA_B64 \
    CORE_ADAPTER_SESSION_INDEX_KEY_B64 CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64 \
    CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64 CORE_ADAPTER_UPSTREAM_API_KEY \
    CORE_ADAPTER_UPSTREAM_API_SECRET CORE_ADAPTER_UPSTREAM_REQUEST_SIGNING_KEY_B64 \
    CORE_ADAPTER_UPSTREAM_CA_B64
if grep -q '^CORE_ADAPTER_UPSTREAM_RESPONSE_SIGNING_KEY_B64_FILE=' "$ADAPTER_ENV"; then
    validate_secret_contract "$ADAPTER_ENV" "$adapter_root" \
        /run/rageauth-core-adapter-secrets \
        CORE_ADAPTER_UPSTREAM_RESPONSE_SIGNING_KEY_B64
fi
validate_secret_contract "$SIGNER_ENV" "$signer_root" /run/rageauth-signer-secrets \
    TRUST_SERVICE_SERVER_CERT_PEM TRUST_SERVICE_SERVER_KEY_PEM \
    TRUST_SERVICE_CLIENT_CA_PEM TRUST_SERVICE_SHARED_KEY_B64 \
    TRUST_SERVICE_REDIS_URL TRUST_SERVICE_REDIS_CA_PEM \
    TRUST_SIGNING_PRIVATE_KEY_PEM TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE
validate_secret_contract "$AUDIT_ENV" "$audit_root" /run/rageauth-audit-secrets \
    TRUST_SERVICE_SERVER_CERT_PEM TRUST_SERVICE_SERVER_KEY_PEM \
    TRUST_SERVICE_CLIENT_CA_PEM TRUST_SERVICE_SHARED_KEY_B64 \
    TRUST_SERVICE_REDIS_URL TRUST_SERVICE_REDIS_CA_PEM \
    TRUST_AUDIT_CHAIN_KEY_B64 TRUST_AUDIT_RECORD_KEY

cmp -s "$gateway_root/RAGEAUTH_API_KEY" "$adapter_root/CORE_ADAPTER_INBOUND_API_KEY" ||
    fail "Gateway and adapter inbound API keys differ"
cmp -s "$gateway_root/RAGEAUTH_API_SECRET" "$adapter_root/CORE_ADAPTER_INBOUND_API_SECRET" ||
    fail "Gateway and adapter inbound API secrets differ"
cmp -s "$gateway_root/RAGEAUTH_REQUEST_SIGNING_KEY" "$adapter_root/CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64" ||
    fail "Gateway and adapter request-signing keys differ"
cmp -s "$gateway_root/RAGEAUTH_RESPONSE_SIGNING_KEY" "$adapter_root/CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64" ||
    fail "Gateway and adapter response-signing keys differ"
cmp -s "$gateway_root/V2_SIGNING_SERVICE_SHARED_KEY_B64" "$signer_root/TRUST_SERVICE_SHARED_KEY_B64" ||
    fail "Gateway and signer authentication keys differ"
cmp -s "$gateway_root/REMOTE_AUDIT_SHARED_KEY_B64" "$audit_root/TRUST_SERVICE_SHARED_KEY_B64" ||
    fail "Gateway and audit authentication keys differ"
cmp -s "$gateway_root/LOG_MONITOR_HASH_KEY" "$audit_root/TRUST_AUDIT_RECORD_KEY" ||
    fail "Gateway audit-record and collector verification keys differ"
for left in \
    "$gateway_root/RAGEAUTH_API_KEY" \
    "$gateway_root/RAGEAUTH_API_SECRET" \
    "$gateway_root/RAGEAUTH_REQUEST_SIGNING_KEY" \
    "$gateway_root/RAGEAUTH_RESPONSE_SIGNING_KEY" \
    "$gateway_root/BACKEND_SESSION_SECRET" \
    "$gateway_root/SESSION_ENCRYPTION_KEY" \
    "$gateway_root/LOADER_GATEWAY_ADMIN_KEY" \
    "$gateway_root/LOADER_GATEWAY_ADMIN_SIGNING_KEY" \
    "$gateway_root/LOADER_MANIFEST_SIGNING_KEY" \
    "$gateway_root/LOG_MONITOR_HASH_KEY" \
    "$gateway_root/V2_SIGNING_SERVICE_SHARED_KEY_B64" \
    "$gateway_root/REMOTE_AUDIT_SHARED_KEY_B64" \
    "$gateway_root/V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64"
do
    for right in \
        "$gateway_root/RAGEAUTH_API_KEY" \
        "$gateway_root/RAGEAUTH_API_SECRET" \
        "$gateway_root/RAGEAUTH_REQUEST_SIGNING_KEY" \
        "$gateway_root/RAGEAUTH_RESPONSE_SIGNING_KEY" \
        "$gateway_root/BACKEND_SESSION_SECRET" \
        "$gateway_root/SESSION_ENCRYPTION_KEY" \
        "$gateway_root/LOADER_GATEWAY_ADMIN_KEY" \
        "$gateway_root/LOADER_GATEWAY_ADMIN_SIGNING_KEY" \
        "$gateway_root/LOADER_MANIFEST_SIGNING_KEY" \
        "$gateway_root/LOG_MONITOR_HASH_KEY" \
        "$gateway_root/V2_SIGNING_SERVICE_SHARED_KEY_B64" \
        "$gateway_root/REMOTE_AUDIT_SHARED_KEY_B64" \
        "$gateway_root/V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64"
    do
        [ "$left" = "$right" ] && continue
        cmp -s "$left" "$right" && fail "Production secrets are reused"
    done
done

grep -Fqx 'DEPLOYMENT_SECURITY_PROFILE=single-host-hardened' "$GATEWAY_ENV" ||
    fail "Gateway security profile is incorrect"
grep -Fqx 'V2_DEVICE_ATTESTATION_MODE=off' "$GATEWAY_ENV" ||
    fail "Single-host profile must disable unverifiable remote attestation"
grep -Fqx 'V2_REJECT_SOFTWARE_DEVICE_KEYS=false' "$GATEWAY_ENV" ||
    fail "Single-host profile must not trust an unverifiable storage claim"
grep -Fqx 'V2_HARDWARE_INVENTORY_MODE=optional' "$GATEWAY_ENV" ||
    fail "Production hardware inventory must be explicitly optional"
grep -Fqx 'V2_HARDWARE_INVENTORY_RETENTION_SECONDS=2592000' "$GATEWAY_ENV" ||
    fail "Production hardware inventory retention must be 30 days"
grep -Fqx 'V2_SIGNING_PROVIDER=remote' "$GATEWAY_ENV" ||
    fail "Gateway must use the isolated signing service"
grep -Fqx 'REMOTE_AUDIT_REQUIRED=true' "$GATEWAY_ENV" ||
    fail "Remote audit collector must be required"
grep -Fqx 'INTERNAL_SERVICE_REQUIRE_MTLS=true' "$GATEWAY_ENV" ||
    fail "Internal service mTLS must be required"
grep -Fqx 'LEGACY_PROTOCOL_ENABLED=false' "$GATEWAY_ENV" ||
    fail "V2 gateway must not expose the legacy protocol"
grep -Fqx 'CORE_ADAPTER_UPSTREAM_BASE_URL=https://v1-core-bridge:3240/api/integration/' "$ADAPTER_ENV" ||
    fail "Core adapter must use the isolated V1 bridge"
grep -Fqx 'CORE_ADAPTER_UPSTREAM_HEALTH_URL=https://v1-core-bridge:3240/api/health' "$ADAPTER_ENV" ||
    fail "Core adapter health checks must use the isolated V1 bridge"
upstream_host="$(read_env_value "$ADAPTER_ENV" CORE_ADAPTER_UPSTREAM_HOST_HEADER)"
[ -n "$upstream_host" ] || fail "Core adapter upstream Host header is missing"
grep -Fqx "        proxy_set_header Host $upstream_host;" "$bridge_config" ||
    fail "V1 bridge does not enforce the provisioned upstream Host header"
! grep -Fq 'proxy_set_header Host $http_host;' "$bridge_config" ||
    fail "V1 bridge reflects an untrusted client Host header"
! find "$gateway_root" -maxdepth 1 -type f -iname '*private*' | grep -q . ||
    fail "Gateway secret root contains private signing material"

gateway_app="$(read_env_value "$GATEWAY_ENV" V2_APPLICATION_ID)"
[ "$gateway_app" = "$(read_env_value "$GATEWAY_ENV" RAGEAUTH_APPLICATION_ID)" ] ||
    fail "Gateway V2 and RageAuth application IDs differ"
[ "$gateway_app" = "$(read_env_value "$SIGNER_ENV" TRUST_SIGNING_APPLICATION_ID)" ] ||
    fail "Gateway and signer application IDs differ"
[ "$(read_env_value "$GATEWAY_ENV" V2_SIGNING_KEY_ID)" = \
  "$(read_env_value "$SIGNER_ENV" TRUST_SIGNING_KEY_ID)" ] ||
    fail "Gateway and signer key IDs differ"
[ "$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_SIGNING_KEY_ID)" = \
  "$(read_env_value "$GATEWAY_ENV" V2_SIGNING_KEY_ID)" ] ||
    fail "SDK and gateway signing key IDs differ"

TEMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEMP_ROOT"' EXIT HUP INT TERM
base64 --decode \
    "$gateway_root/V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64" \
    >"$TEMP_ROOT/hardware-inventory.key" 2>/dev/null ||
    fail "Hardware inventory encryption key is not valid base64"
[ "$(wc -c <"$TEMP_ROOT/hardware-inventory.key")" -eq 32 ] ||
    fail "Hardware inventory encryption key must decode to 32 bytes"
[ "$(openssl base64 -A -in "$TEMP_ROOT/hardware-inventory.key")" = \
  "$(cat "$gateway_root/V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64")" ] ||
    fail "Hardware inventory encryption key is not canonical base64"
base64 --decode "$gateway_root/INTERNAL_SERVICE_CLIENT_CERT_B64" >"$TEMP_ROOT/gateway-client.pem"
base64 --decode "$gateway_root/INTERNAL_SERVICE_CLIENT_KEY_B64" >"$TEMP_ROOT/gateway-client.key"
base64 --decode "$gateway_root/INTERNAL_SERVICE_CA_B64" >"$TEMP_ROOT/ca.pem"
base64 --decode "$adapter_root/CORE_ADAPTER_SERVER_CERT_B64" >"$TEMP_ROOT/adapter.pem"
base64 --decode "$adapter_root/CORE_ADAPTER_SERVER_KEY_B64" >"$TEMP_ROOT/adapter.key"
base64 --decode "$adapter_root/CORE_ADAPTER_UPSTREAM_CA_B64" >"$TEMP_ROOT/upstream-ca.pem"
check_key_pair "$TEMP_ROOT/gateway-client.pem" "$TEMP_ROOT/gateway-client.key" gateway-client
check_key_pair "$TEMP_ROOT/adapter.pem" "$TEMP_ROOT/adapter.key" core-adapter
check_key_pair "$signer_root/TRUST_SERVICE_SERVER_CERT_PEM" "$signer_root/TRUST_SERVICE_SERVER_KEY_PEM" signer
check_key_pair "$audit_root/TRUST_SERVICE_SERVER_CERT_PEM" "$audit_root/TRUST_SERVICE_SERVER_KEY_PEM" audit
check_key_pair "$edge_root/server.pem" "$edge_root/server.key" public-edge
check_key_pair "$ROOT/pki/standby/public-edge-standby.pem" \
    "$ROOT/pki/standby/public-edge-standby.key" public-edge-standby
check_key_pair "$bridge_root/server.pem" "$bridge_root/server.key" v1-bridge
check_key_pair "$ROOT/pki/standby/v1-bridge-standby.pem" \
    "$ROOT/pki/standby/v1-bridge-standby.key" v1-bridge-standby
for certificate in \
    "$TEMP_ROOT/gateway-client.pem" "$TEMP_ROOT/adapter.pem" \
    "$signer_root/TRUST_SERVICE_SERVER_CERT_PEM" \
    "$audit_root/TRUST_SERVICE_SERVER_CERT_PEM"
do
    openssl verify -CAfile "$TEMP_ROOT/ca.pem" "$certificate" >/dev/null ||
        fail "Internal certificate chain verification failed"
    openssl x509 -checkend 2592000 -noout -in "$certificate" ||
        fail "Internal certificate expires within 30 days"
done
for certificate in \
    "$edge_root/server.pem" \
    "$ROOT/pki/standby/public-edge-standby.pem" \
    "$bridge_root/server.pem" \
    "$ROOT/pki/standby/v1-bridge-standby.pem"
do
    openssl verify -purpose sslserver -CAfile "$TEMP_ROOT/ca.pem" \
        "$certificate" >/dev/null ||
        fail "Public V2 edge certificate chain verification failed"
    openssl x509 -checkend 7776000 -noout -in "$certificate" ||
        fail "Public V2 edge certificate expires within 90 days"
done
cmp -s "$TEMP_ROOT/upstream-ca.pem" "$TEMP_ROOT/ca.pem" ||
    fail "Core adapter upstream CA differs from the internal trust root"
openssl x509 -text -noout -in "$TEMP_ROOT/adapter.pem" | grep -Fq 'DNS:core-adapter-a' ||
    fail "Adapter certificate is missing core-adapter-a SAN"
openssl x509 -text -noout -in "$TEMP_ROOT/adapter.pem" | grep -Fq 'DNS:core-adapter-b' ||
    fail "Adapter certificate is missing core-adapter-b SAN"
openssl x509 -text -noout -in "$signer_root/TRUST_SERVICE_SERVER_CERT_PEM" | grep -Fq 'DNS:signer-v2' ||
    fail "Signer certificate is missing signer-v2 SAN"
openssl x509 -text -noout -in "$audit_root/TRUST_SERVICE_SERVER_CERT_PEM" | grep -Fq 'DNS:audit-v2' ||
    fail "Audit certificate is missing audit-v2 SAN"
openssl x509 -text -noout -in "$bridge_root/server.pem" | grep -Fq 'DNS:v1-core-bridge' ||
    fail "V1 bridge certificate is missing v1-core-bridge SAN"

[ "$(spki_pin "$TEMP_ROOT/adapter.pem")" = "$(read_env_value "$GATEWAY_ENV" RAGEAUTH_TLS_SPKI_SHA256_B64)" ] ||
    fail "Adapter primary SPKI pin is incorrect"
[ "$(spki_pin "$ROOT/pki/standby/core-adapter-standby.pem")" = "$(read_env_value "$GATEWAY_ENV" RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64)" ] ||
    fail "Adapter backup SPKI pin is incorrect"
[ "$(spki_pin "$signer_root/TRUST_SERVICE_SERVER_CERT_PEM")" = "$(read_env_value "$GATEWAY_ENV" V2_SIGNING_SERVICE_SPKI_SHA256_B64)" ] ||
    fail "Signer primary SPKI pin is incorrect"
[ "$(spki_pin "$ROOT/pki/standby/signer-standby.pem")" = "$(read_env_value "$GATEWAY_ENV" V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64)" ] ||
    fail "Signer backup SPKI pin is incorrect"
[ "$(spki_pin "$audit_root/TRUST_SERVICE_SERVER_CERT_PEM")" = "$(read_env_value "$GATEWAY_ENV" REMOTE_AUDIT_SPKI_SHA256_B64)" ] ||
    fail "Audit primary SPKI pin is incorrect"
[ "$(spki_pin "$ROOT/pki/standby/audit-standby.pem")" = "$(read_env_value "$GATEWAY_ENV" REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64)" ] ||
    fail "Audit backup SPKI pin is incorrect"
[ "$(spki_pin "$bridge_root/server.pem")" = "$(read_env_value "$ADAPTER_ENV" CORE_ADAPTER_UPSTREAM_TLS_SPKI_SHA256_B64)" ] ||
    fail "V1 bridge primary SPKI pin is incorrect"
[ "$(spki_pin "$ROOT/pki/standby/v1-bridge-standby.pem")" = "$(read_env_value "$ADAPTER_ENV" CORE_ADAPTER_UPSTREAM_TLS_BACKUP_SPKI_SHA256_B64)" ] ||
    fail "V1 bridge backup SPKI pin is incorrect"
gateway_fingerprint="$(fingerprint "$TEMP_ROOT/gateway-client.pem")"
printf ',%s,' "$(read_env_value "$ADAPTER_ENV" CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256 | tr '[:upper:]' '[:lower:]' | tr -d ': ')" |
    grep -Fq ",$gateway_fingerprint," ||
    fail "Adapter does not allow the gateway mTLS certificate"
printf ',%s,' "$(read_env_value "$SIGNER_ENV" TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256 | tr '[:upper:]' '[:lower:]' | tr -d ': ')" |
    grep -Fq ",$gateway_fingerprint," ||
    fail "Signer does not allow the gateway mTLS certificate"
printf ',%s,' "$(read_env_value "$AUDIT_ENV" TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256 | tr '[:upper:]' '[:lower:]' | tr -d ': ')" |
    grep -Fq ",$gateway_fingerprint," ||
    fail "Audit collector does not allow the gateway mTLS certificate"

openssl pkey -in "$signer_root/TRUST_SIGNING_PRIVATE_KEY_PEM" \
    -passin "file:$signer_root/TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE" \
    -pubout -outform DER 2>/dev/null | tail -c 32 >"$TEMP_ROOT/signing.raw"
actual_signing_public="$(openssl base64 -A -in "$TEMP_ROOT/signing.raw" | tr '+/' '-_' | tr -d '=')"
[ "$actual_signing_public" = "$(read_env_value "$GATEWAY_ENV" V2_SIGNING_PUBLIC_KEY_B64URL)" ] ||
    fail "Gateway signing public key does not match the signer private key"
[ "$actual_signing_public" = "$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_SIGNING_PUBLIC_KEY_B64URL)" ] ||
    fail "SDK primary signing public key does not match the signer"
validate_file "$ROOT/offline/v2-signing-standby-private.pem" 0:0 400
validate_file "$ROOT/offline/v2-signing-standby-passphrase" 0:0 400
validate_file "$ROOT/release/current/v2-signing-standby-public.raw" 0:0 444
openssl pkey -in "$ROOT/offline/v2-signing-standby-private.pem" \
    -passin "file:$ROOT/offline/v2-signing-standby-passphrase" \
    -pubout -outform DER 2>/dev/null | tail -c 32 >"$TEMP_ROOT/signing-standby.raw"
cmp -s "$TEMP_ROOT/signing-standby.raw" \
    "$ROOT/release/current/v2-signing-standby-public.raw" ||
    fail "Standby signing public key does not match its private key"
secondary_signing_public="$(openssl base64 -A -in "$TEMP_ROOT/signing-standby.raw" | tr '+/' '-_' | tr -d '=')"
[ "$secondary_signing_public" = \
  "$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_SECONDARY_SIGNING_PUBLIC_KEY_B64URL)" ] ||
    fail "SDK standby signing public key is incorrect"
[ "$actual_signing_public" != "$secondary_signing_public" ] ||
    fail "Primary and standby signing keys are identical"
[ "$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_SIGNING_KEY_ID)" != \
  "$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID)" ] ||
    fail "Primary and standby signing key IDs are identical"

validate_file "$ROOT/release/current/v2-edge-ca.pem" 0:0 444
cmp -s "$ROOT/release/current/v2-edge-ca.pem" "$TEMP_ROOT/ca.pem" ||
    fail "SDK edge CA does not match the provisioned trust root"
edge_primary_pin="$(spki_pin "$edge_root/server.pem")"
edge_backup_pin="$(spki_pin "$ROOT/pki/standby/public-edge-standby.pem")"
[ "$edge_primary_pin" != "$edge_backup_pin" ] ||
    fail "Public V2 edge certificates use the same SPKI"
expected_edge_pinset="sha256//$edge_primary_pin;sha256//$edge_backup_pin"
[ "$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_TLS_SPKI_PIN)" = \
  "$expected_edge_pinset" ] ||
    fail "SDK public TLS pinset does not match the active and standby edge certificates"
[ "$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_TLS_CA_CERT_FILE)" = \
  "$ROOT/release/current/v2-edge-ca.pem" ] ||
    fail "SDK CA path does not identify the provisioned edge CA"
public_tls_ip="$(read_env_value "$PROVISION_RECORD" public_tls_ip)"
public_tls_dns="$(read_env_value "$PROVISION_RECORD" public_tls_dns)"
openssl x509 -text -noout -in "$edge_root/server.pem" |
    grep -Fq "IP Address:$public_tls_ip" ||
    fail "Public edge certificate is missing its IP SAN"
openssl x509 -text -noout -in "$edge_root/server.pem" |
    grep -Fq "DNS:$public_tls_dns" ||
    fail "Public edge certificate is missing its DNS SAN"

for file in ca.pem server.pem server.key users.acl redis.conf health-password; do
    validate_file "$redis_config/$file" 999:999 400
done
check_key_pair "$redis_config/server.pem" "$redis_config/server.key" redis
grep -Fqx 'user default off' "$redis_config/users.acl" ||
    fail "Redis default ACL user is not disabled"
for user in gateway adapter signer audit health; do
    grep -Eq "^user $user on >[0-9a-f]{64}( |$)" "$redis_config/users.acl" ||
        fail "Redis ACL user is invalid: $user"
done

bridge_primary_pin="$(spki_pin "$bridge_root/server.pem")"
bridge_backup_pin="$(spki_pin "$ROOT/pki/standby/v1-bridge-standby.pem")"
[ "$bridge_primary_pin" != "$bridge_backup_pin" ] ||
    fail "V1 bridge certificates use the same SPKI"
[ "$bridge_primary_pin" = "$(read_env_value "$PROVISION_RECORD" v1_bridge_primary_spki_sha256_b64)" ] ||
    fail "V1 bridge primary pin differs from the provision record"
[ "$bridge_backup_pin" = "$(read_env_value "$PROVISION_RECORD" v1_bridge_backup_spki_sha256_b64)" ] ||
    fail "V1 bridge backup pin differs from the provision record"
v1_backend_container="$(
    docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q authgate-backend
)"
[ -n "$v1_backend_container" ] || fail "V1 authgate-backend container is unavailable"
docker inspect "$v1_backend_container" |
    python3 -c '
import json
import sys

network = sys.argv[1]
document = json.load(sys.stdin)
entry = document[0].get("NetworkSettings", {}).get("Networks", {}).get(network)
if not entry or not entry.get("IPAddress"):
    raise SystemExit("V1 backend is not attached to the provisioned core network")
' "$v1_core_network" || fail "V1 backend network attachment is invalid"
for pair in \
    "gateway:$gateway_root/REDIS_URL" \
    "adapter:$adapter_root/CORE_ADAPTER_REDIS_URL" \
    "signer:$signer_root/TRUST_SERVICE_REDIS_URL" \
    "audit:$audit_root/TRUST_SERVICE_REDIS_URL"
do
    user="${pair%%:*}"
    path="${pair#*:}"
    grep -Eq "^rediss://$user:[0-9a-f]{64}@redis-v2:6379/0$" "$path" ||
        fail "Redis URL is invalid for $user"
done

"$VERIFY_IMAGE"
edge_image="$(read_env_value "$COMPOSE_ENV" V2_EDGE_IMAGE)"
docker run --rm --network none --read-only --user 101:101 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=4m,uid=101,gid=101 \
    --tmpfs /var/cache/nginx:rw,noexec,nosuid,nodev,size=4m,uid=101,gid=101 \
    --add-host gateway-a:127.0.0.1 --add-host gateway-b:127.0.0.1 \
    -v "$edge_config:/etc/nginx/nginx.conf:ro" \
    -v "$edge_root:/run/rageauth-edge-secrets:ro" \
    --entrypoint nginx "$edge_image" -t
docker run --rm --network none --read-only --user 101:101 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=4m,uid=101,gid=101 \
    --tmpfs /var/cache/nginx:rw,noexec,nosuid,nodev,size=4m,uid=101,gid=101 \
    --add-host authgate-backend:127.0.0.1 \
    -v "$bridge_config:/etc/nginx/nginx.conf:ro" \
    -v "$bridge_root:/run/rageauth-v1-bridge-secrets:ro" \
    --entrypoint nginx "$edge_image" -t
compose_json="$TEMP_ROOT/compose.json"
docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
    config --format json >"$compose_json"
python3 - "$compose_json" "$v1_core_network" <<'PY'
import json
import ipaddress
import re
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    config = json.load(handle)
services = config.get("services", {})
expected = {
    "edge-v2": {"v2-edge"},
    "v1-core-bridge": {"v2-egress", "v1-core"},
    "gateway-a": {"v2-edge", "v2-core", "v2-trust", "v2-state"},
    "gateway-b": {"v2-edge", "v2-core", "v2-trust", "v2-state"},
    "core-adapter-a": {"v2-core", "v2-state", "v2-egress"},
    "core-adapter-b": {"v2-core", "v2-state", "v2-egress"},
    "signer-v2": {"v2-trust", "v2-state"},
    "audit-v2": {"v2-trust", "v2-state"},
    "redis-v2": {"v2-state"},
}
subnets = {
    "v2-edge": ipaddress.ip_network("172.31.244.0/28"),
    "v2-core": ipaddress.ip_network("172.31.245.0/28"),
    "v2-trust": ipaddress.ip_network("172.31.246.0/28"),
    "v2-state": ipaddress.ip_network("172.31.247.0/28"),
    "v2-egress": ipaddress.ip_network("172.31.248.0/28"),
}
expected_addresses = {
    ("edge-v2", "v2-edge"): "172.31.244.3",
    ("v1-core-bridge", "v2-egress"): "172.31.248.3",
    ("gateway-a", "v2-edge"): "172.31.244.10",
    ("gateway-a", "v2-core"): "172.31.245.10",
    ("gateway-a", "v2-trust"): "172.31.246.10",
    ("gateway-a", "v2-state"): "172.31.247.10",
    ("gateway-b", "v2-edge"): "172.31.244.11",
    ("gateway-b", "v2-core"): "172.31.245.11",
    ("gateway-b", "v2-trust"): "172.31.246.11",
    ("gateway-b", "v2-state"): "172.31.247.11",
    ("core-adapter-a", "v2-core"): "172.31.245.12",
    ("core-adapter-a", "v2-state"): "172.31.247.12",
    ("core-adapter-a", "v2-egress"): "172.31.248.12",
    ("core-adapter-b", "v2-core"): "172.31.245.13",
    ("core-adapter-b", "v2-state"): "172.31.247.13",
    ("core-adapter-b", "v2-egress"): "172.31.248.13",
    ("signer-v2", "v2-trust"): "172.31.246.12",
    ("signer-v2", "v2-state"): "172.31.247.14",
    ("audit-v2", "v2-trust"): "172.31.246.13",
    ("audit-v2", "v2-state"): "172.31.247.9",
    ("redis-v2", "v2-state"): "172.31.247.2",
}
expected_pids_limits = {
    "edge-v2": 48,
    "v1-core-bridge": 32,
    "gateway-a": 192,
    "gateway-b": 192,
    "core-adapter-a": 96,
    "core-adapter-b": 96,
    "signer-v2": 64,
    "audit-v2": 64,
    "redis-v2": 96,
}
allocated_addresses = set()
if set(services) != set(expected):
    raise SystemExit("unexpected single-host service set")
for name, networks in expected.items():
    service = services[name]
    actual = set((service.get("networks") or {}).keys())
    if actual != networks:
        raise SystemExit(f"{name} has unexpected networks: {sorted(actual)}")
    for network_name, network_config in (service.get("networks") or {}).items():
        configured_address = (network_config or {}).get("ipv4_address")
        expected_address = expected_addresses.get((name, network_name))
        if configured_address != expected_address:
            raise SystemExit(
                f"{name} has unexpected address on {network_name}: {configured_address}"
            )
        if expected_address is None:
            continue
        address = ipaddress.ip_address(configured_address)
        network = subnets[network_name]
        if (
            address not in network
            or address == network.network_address
            or address == network.broadcast_address
        ):
            raise SystemExit(
                f"{name} uses a non-host address on {network_name}: {address}"
            )
        allocation = (network_name, address)
        if allocation in allocated_addresses:
            raise SystemExit(f"duplicate address allocation: {network_name} {address}")
        allocated_addresses.add(allocation)
    if service.get("privileged") or service.get("network_mode") == "host":
        raise SystemExit(f"{name} enables a privileged isolation bypass")
    ports = service.get("ports") or []
    if name == "edge-v2":
        if len(ports) != 1:
            raise SystemExit("edge-v2 must publish exactly one TLS port")
        port = ports[0]
        if (
            int(port.get("target", 0)) != 8443
            or str(port.get("published", "")) != "8443"
            or port.get("protocol", "tcp") != "tcp"
        ):
            raise SystemExit("edge-v2 publishes an unexpected port")
    elif ports:
        raise SystemExit(f"{name} publishes a host port")
    if not service.get("read_only"):
        raise SystemExit(f"{name} root filesystem is writable")
    if int(service.get("pids_limit", 0)) != expected_pids_limits[name]:
        raise SystemExit(f"{name} has an unexpected cgroup PID limit")
    if "nproc" in (service.get("ulimits") or {}):
        raise SystemExit(
            f"{name} uses a host-UID-wide nproc limit instead of its cgroup PID limit"
        )
    if "ALL" not in (service.get("cap_drop") or []):
        raise SystemExit(f"{name} does not drop all capabilities")
    if "no-new-privileges:true" not in (service.get("security_opt") or []):
        raise SystemExit(f"{name} permits privilege escalation")
    if service.get("devices") or service.get("pid") == "host":
        raise SystemExit(f"{name} exposes a host kernel boundary")
    image = service.get("image", "")
    application_services = {
        "gateway-a", "gateway-b", "core-adapter-a", "core-adapter-b",
        "signer-v2", "audit-v2"
    }
    if name in application_services:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise SystemExit(f"{name} does not use an immutable local content ID")
    elif not re.fullmatch(r"[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}", image):
        raise SystemExit(f"{name} dependency image is not digest-pinned")
networks = config.get("networks", {})
expected_networks = {"v2-edge", "v2-core", "v2-trust", "v2-state", "v2-egress", "v1-core"}
if set(networks) != expected_networks:
    raise SystemExit("unexpected single-host network set")
if networks["v1-core"].get("name") != sys.argv[2]:
    raise SystemExit("compose V1 core network differs from the provisioned network")
PY

image="$(read_env_value "$COMPOSE_ENV" V2_GATEWAY_IMAGE)"
docker run --rm --network none --read-only --user 10001:10001 \
    --env-file "$GATEWAY_ENV" \
    -e SECURITY_AUDIT_LOG_PATH=/tmp/preflight-audit.log \
    -e LOG_MONITOR_SERVICE_NAME=rageauth-v2-single-host-preflight \
    -v "$gateway_root:/run/rageauth-secrets:ro" \
    -v "$artifact_root:/opt/rageauth-v2/artifacts:ro" \
    --entrypoint node "$image" \
    -e "import('./dist/config/env.js').then(()=>console.log('GATEWAY_CONFIG_OK'))"
docker run --rm --network none --read-only --user 10001:10001 \
    --env-file "$ADAPTER_ENV" \
    -v "$adapter_root:/run/rageauth-core-adapter-secrets:ro" \
    --entrypoint node "$image" \
    -e "import('./dist/coreAdapter/config.js').then(m=>m.loadCoreAdapterConfig()).then(()=>console.log('ADAPTER_CONFIG_OK'))"
docker run --rm --network none --read-only --user 10001:10001 \
    --env-file "$SIGNER_ENV" \
    -v "$signer_root:/run/rageauth-signer-secrets:ro" \
    --entrypoint node "$image" \
    -e "import('./dist/singleHostTrust/config.js').then(m=>m.loadTrustServiceConfig()).then(()=>console.log('SIGNER_CONFIG_OK'))"
docker run --rm --network none --read-only --user 10001:10001 \
    --env-file "$AUDIT_ENV" \
    -v "$audit_root:/run/rageauth-audit-secrets:ro" \
    --entrypoint node "$image" \
    -e "import('./dist/singleHostTrust/config.js').then(m=>m.loadTrustServiceConfig()).then(()=>console.log('AUDIT_CONFIG_OK'))"

for service in authgate-backend authgate-frontend secure-loader-gateway cod-secure-loader-gateway nginx; do
    check_v1_service "$service"
done
check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health

rm -rf "$TEMP_ROOT"
trap - EXIT HUP INT TERM
printf 'Single-host V2 preflight passed. V1 was inspected but not changed.\n'
