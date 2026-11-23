#!/bin/sh
set -eu
umask 077

ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated}"
COMPOSE_FILE="$ROOT/docker-compose.v2-isolated.yml"
COMPOSE_ENV="$ROOT/.env.compose"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
V1_COMPOSE="${V1_COMPOSE:-}"
V1_BACKEND_SERVICE="${V1_BACKEND_SERVICE:-}"
V1_WORKER_SERVICE="${V1_WORKER_SERVICE:-}"
V1_FRONTEND_SERVICE="${V1_FRONTEND_SERVICE:-}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

assert_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail "Required regular file is missing: $1"
}

assert_mode() {
    actual="$(stat -c '%a' "$1")"
    [ "$actual" = "$2" ] || fail "Unsafe mode on $1: $actual"
}

assert_owner() {
    actual="$(stat -c '%u:%g' "$1")"
    [ "$actual" = "$2" ] || fail "Unsafe owner on $1: $actual"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk basename cat cmp curl docker find grep id mktemp openssl python3 rm sha256sum sort stat tr wc; do
    require_command "$command"
done
if [ -z "$V1_COMPOSE" ]; then
    if [ -f "$V1_ROOT/docker-compose.yaml" ] && [ ! -L "$V1_ROOT/docker-compose.yaml" ]; then
        V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
    elif [ -f "$V1_ROOT/docker-compose.yml" ] && [ ! -L "$V1_ROOT/docker-compose.yml" ]; then
        V1_COMPOSE="$V1_ROOT/docker-compose.yml"
    else
        fail "V1 Compose file could not be resolved"
    fi
fi
if [ -z "$V1_BACKEND_SERVICE" ]; then
    if docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" config --services | grep -qx authgate-backend; then
        V1_BACKEND_SERVICE=authgate-backend
    elif docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" config --services | grep -qx backend; then
        V1_BACKEND_SERVICE=backend
    else
        fail "V1 backend service could not be resolved"
    fi
fi
if [ -z "$V1_WORKER_SERVICE" ]; then
    if docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" config --services | grep -qx authgate-background-worker; then
        V1_WORKER_SERVICE=authgate-background-worker
    elif docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" config --services | grep -qx background-worker; then
        V1_WORKER_SERVICE=background-worker
    elif docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" config --services | grep -qx worker; then
        V1_WORKER_SERVICE=worker
    else
        fail "V1 worker service could not be resolved"
    fi
fi
if [ -z "$V1_FRONTEND_SERVICE" ]; then
    if docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" config --services | grep -qx authgate-frontend; then
        V1_FRONTEND_SERVICE=authgate-frontend
    elif docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" config --services | grep -qx frontend; then
        V1_FRONTEND_SERVICE=frontend
    else
        fail "V1 frontend service could not be resolved"
    fi
fi
[ -d "$ROOT" ] && [ ! -L "$ROOT" ] || fail "V2 deployment root is unsafe"
[ -z "$(find "$ROOT" -xdev -type l -print -quit)" ] ||
    fail "Symbolic links are not allowed below the V2 deployment root"

for file in \
    "$COMPOSE_FILE" "$COMPOSE_ENV" "$ROOT/.provisioned" \
    "$ROOT/.selected-release-id" \
    "$ROOT/identity/application-id" "$ROOT/public-sdk-config.env" \
    "$ROOT/storage/additional-applications.json" \
    "$ROOT/offline/release-signing-public.pem" \
    "$ROOT/artifacts/loader.bin" "$ROOT/v2-public-edge-ca.pem" \
    "$ROOT/isolated-portal-edge-nginx.conf" \
    "$ROOT/isolated-public-edge-nginx.conf" \
    "$ROOT/isolated-core-bridge-nginx.conf" \
    "$ROOT/isolated-admin-bridge-nginx.conf" \
    "$ROOT/nginx-v2-isolated-location.conf"
do
    assert_file "$file"
done
assert_mode "$ROOT/.selected-release-id" 444
assert_mode "$ROOT/offline/release-signing-public.pem" 444
selected_release_id="$(cat "$ROOT/.selected-release-id")"
printf '%s' "$selected_release_id" | grep -Eq '^[0-9A-Za-z._-]{8,64}$' ||
    fail "Selected V2 release ID is invalid"
release_root="$(awk -F= '/^V2_RC6_RELEASE_ROOT=/{print substr($0, index($0, "=") + 1); exit}' "$COMPOSE_ENV")"
case "$release_root" in
    /opt/rageauth-v2-isolated-build/releases/*) ;;
    *) fail "Selected V2 release root is invalid" ;;
esac
[ "$(basename "$release_root")" = "$selected_release_id" ] ||
    fail "Selected V2 release ID and release root differ"
for release_file in release-manifest.txt release-manifest.sig release-signing-public.pem; do
    assert_file "$release_root/$release_file"
done
cmp -s "$ROOT/offline/release-signing-public.pem" \
    "$release_root/release-signing-public.pem" ||
    fail "Selected V2 release is not signed by the pinned release key"
openssl pkeyutl -verify -rawin -pubin \
    -inkey "$ROOT/offline/release-signing-public.pem" \
    -in "$release_root/release-manifest.txt" \
    -sigfile "$release_root/release-manifest.sig" >/dev/null ||
    fail "Selected V2 release signature is invalid"
for route in \
    'proxy_pass http://v2_backend/v2-control-api/ui/admin/auth/token;' \
    'proxy_pass http://v2_backend/v2-control-api/ui/admin/;' \
    'proxy_pass http://v2_backend/v2-control-api/reseller/;'
do
    grep -Fq "$route" "$ROOT/isolated-portal-edge-nginx.conf" ||
        fail "V2 portal backend root-path contract is incomplete"
done
grep -Fq 'absolute_redirect off;' \
    "$ROOT/isolated-portal-edge-nginx.conf" ||
    fail "V2 portal edge can expose its internal scheme or port in redirects"
[ "$(grep -Fc 'proxy_pass http://v2_frontend;' \
    "$ROOT/isolated-portal-edge-nginx.conf")" -eq 3 ] ||
    fail "V2 portal canonical and asset routes are not all proxied to the frontend"
if grep -Fq 'return 308 /v2-admin/;' \
    "$ROOT/isolated-portal-edge-nginx.conf"; then
    fail "V2 portal edge conflicts with the frontend canonical-path redirect"
fi
grep -Fq 'proxy_pass http://v2_core_backend/v2-control-api/integration/;' \
    "$ROOT/isolated-core-bridge-nginx.conf" ||
    fail "V2 core bridge does not preserve the backend root path"
grep -Fq 'location ^~ /v2-control-api/integration/' \
    "$ROOT/isolated-core-bridge-nginx.conf" ||
    fail "V2 core bridge does not expose the signed backend path"
grep -Fq 'proxy_buffering off;' \
    "$ROOT/isolated-core-bridge-nginx.conf" ||
    fail "V2 core bridge can buffer protected responses to its bounded cache"
grep -Fq 'proxy_max_temp_file_size 0;' \
    "$ROOT/isolated-core-bridge-nginx.conf" ||
    fail "V2 core bridge can write protected responses to temporary storage"
grep -Fqx 'CORE_ADAPTER_UPSTREAM_BASE_URL=https://core-bridge:3240/v2-control-api/integration/' \
    "$ROOT/config/core-adapter.env" ||
    fail "V2 core adapter does not sign the isolated backend path"
for edge_config in \
    "$ROOT/isolated-public-edge-nginx.conf" \
    "$ROOT/nginx-v2-isolated-location.conf"
do
    grep -Fq 'location = /v2-loader-gateway/v2/auth/login {' "$edge_config" ||
        fail "V2 edge is missing the bounded encrypted-login route"
    grep -Fq 'location = /v2-loader-gateway/v2/auth/challenge {' "$edge_config" ||
        fail "V2 edge is missing the failover-safe challenge route"
    grep -Fq 'location = /v2-cod-loader-gateway/v2/auth/login {' "$edge_config" ||
        fail "V2 edge is missing the bounded COD encrypted-login route"
    grep -Fq 'location = /v2-cod-loader-gateway/v2/auth/challenge {' "$edge_config" ||
        fail "V2 edge is missing the failover-safe COD challenge route"
    grep -Fq 'location = /v2-cod-loader-gateway/admin {' "$edge_config" ||
        fail "V2 edge exposes the COD administration boundary"
    expected_login_limits=2
    expected_default_limits=4
    expected_failure_rules=4
    expected_challenge_rules=2
    if [ "$edge_config" = "$ROOT/isolated-public-edge-nginx.conf" ]; then
        expected_default_limits=3
    fi
    [ "$(grep -Fc 'client_max_body_size 1200k;' "$edge_config")" -eq "$expected_login_limits" ] ||
        fail "V2 encrypted-login body limit is invalid"
    [ "$(grep -Fc 'client_max_body_size 16k;' "$edge_config")" -eq "$expected_default_limits" ] ||
        fail "V2 default body limit is invalid"
    [ "$(grep -Fc 'proxy_next_upstream error timeout http_502 http_504;' "$edge_config")" -eq "$expected_failure_rules" ] ||
        fail "V2 edge dependency quarantine policy is invalid"
    [ "$(grep -Fc 'proxy_next_upstream error timeout http_502 http_504 non_idempotent;' "$edge_config")" -eq "$expected_challenge_rules" ] ||
        fail "V2 challenge retry policy is invalid"
    [ "$(grep -Fc 'http_503' "$edge_config")" -eq 0 ] ||
        fail "V2 edge must preserve signed gateway 503 responses"
done
[ "$(grep -Fc 'max_fails=1 fail_timeout=10s' "$ROOT/isolated-public-edge-nginx.conf")" -eq 4 ] ||
    fail "V2 direct-edge gateway quarantine is invalid"
[ "$(grep -Fc 'max_fails=1 fail_timeout=10s' "$ROOT/nginx-v2-isolated-upstream.conf")" -eq 4 ] ||
    fail "V2 shared-edge gateway quarantine is invalid"

compose_config="$(mktemp /run/rageauth-v2-compose.XXXXXX)"
docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" config --format json >"$compose_config"
if ! python3 - "$compose_config" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    config = json.load(handle)

services = config.get("services", {})
portal = services.get("portal-edge", {})
public = services.get("public-edge", {})

if portal.get("ports"):
    raise SystemExit("portal-edge must not publish a host port")

ports = public.get("ports") or []
expected_port = any(
    str(port.get("published")) == "8444"
    and port.get("target") == 8444
    and port.get("protocol") == "tcp"
    and port.get("host_ip") == "0.0.0.0"
    for port in ports
)
if not expected_port or len(ports) != 1:
    raise SystemExit("public-edge must publish only 0.0.0.0:8444/tcp")

if set(public.get("networks") or {}) != {"v2-public", "v2-cod-public", "v2-host-edge"}:
    raise SystemExit("public-edge network membership is not isolated")
if set(portal.get("networks") or {}) != {"v2-public", "v2-control"}:
    raise SystemExit("portal-edge network membership is not isolated")

expected_failover = {
    "gateway-a": {
        "RAGEAUTH_BASE_URL": "https://core-adapter-a:3100/api/integration/",
        "RAGEAUTH_HEALTH_URL": "https://core-adapter-a:3100/health/ready",
        "RAGEAUTH_BACKUP_BASE_URL": "https://core-adapter-b:3100/api/integration/",
        "RAGEAUTH_BACKUP_HEALTH_URL": "https://core-adapter-b:3100/health/ready",
    },
    "gateway-b": {
        "RAGEAUTH_BASE_URL": "https://core-adapter-b:3100/api/integration/",
        "RAGEAUTH_HEALTH_URL": "https://core-adapter-b:3100/health/ready",
        "RAGEAUTH_BACKUP_BASE_URL": "https://core-adapter-a:3100/api/integration/",
        "RAGEAUTH_BACKUP_HEALTH_URL": "https://core-adapter-a:3100/health/ready",
    },
}
for name, expected in expected_failover.items():
    environment = services.get(name, {}).get("environment") or {}
    if any(environment.get(key) != value for key, value in expected.items()):
        raise SystemExit(f"{name} core-adapter failover configuration is invalid")

host_edge = (config.get("networks") or {}).get("v2-host-edge") or {}
if host_edge.get("name") != "rageauth-v2-isolated-host-edge" or not host_edge.get("external"):
    raise SystemExit("host-edge network declaration is invalid")
cod_edge = (config.get("networks") or {}).get("v2-cod-public") or {}
if cod_edge.get("name") != "rageauth-v2-cod-public" or not cod_edge.get("external"):
    raise SystemExit("COD edge network declaration is invalid")
PY
then
    rm -f "$compose_config"
    fail "V2 host-edge topology check failed"
fi
rm -f "$compose_config"
assert_mode "$COMPOSE_ENV" 400
assert_mode "$ROOT/identity/application-id" 400
assert_mode "$ROOT/storage/additional-applications.json" 400
assert_owner "$ROOT/storage/additional-applications.json" 10001:10001
assert_mode "$ROOT/artifacts/loader.bin" 444
python3 - "$ROOT/storage/additional-applications.json" <<'PY'
import json
import sys
from uuid import UUID

with open(sys.argv[1], encoding="utf-8") as handle:
    value = json.load(handle)
if not isinstance(value, dict) or set(value) != {"version", "applications"}:
    raise SystemExit("V2 additional application manifest schema is invalid")
if value["version"] != 1 or isinstance(value["version"], bool):
    raise SystemExit("V2 additional application manifest version is invalid")
entries = value["applications"]
if not isinstance(entries, list) or len(entries) > 16:
    raise SystemExit("V2 additional application manifest count is invalid")
ids = set()
names = set()
for entry in entries:
    if not isinstance(entry, dict) or set(entry) != {"id", "name"}:
        raise SystemExit("V2 additional application entry schema is invalid")
    try:
        application_id = UUID(entry["id"])
    except (TypeError, ValueError):
        raise SystemExit("V2 additional application ID is invalid")
    name = entry["name"]
    if str(application_id) != entry["id"] or application_id.version != 4:
        raise SystemExit("V2 additional application ID is not canonical UUIDv4")
    if not isinstance(name, str) or name != name.strip() or not 1 <= len(name) <= 255:
        raise SystemExit("V2 additional application name is invalid")
    if application_id in ids or name.casefold() in names:
        raise SystemExit("V2 additional application identity is duplicated")
    ids.add(application_id)
    names.add(name.casefold())
PY
printf '%s' "$(cat "$ROOT/identity/application-id")" |
    grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' ||
    fail "V2 application ID is not a canonical UUIDv4"
grep -Eq '^RAGEAUTH_V2_BASE_URL=https://91\.208\.206\.112:8444/v2-loader-gateway$' \
    "$ROOT/public-sdk-config.env" || fail "Public SDK route is incorrect"
grep -Eq '^RAGEAUTH_V2_GATEWAY_URL=https://91\.208\.206\.112:8444/v2-loader-gateway$' \
    "$ROOT/public-sdk-config.env" || fail "SDK gateway route is incorrect"
grep -Eq '^RAGEAUTH_V2_SERVER_PUBLIC_KEY=[A-Za-z0-9_-]{43}$' \
    "$ROOT/public-sdk-config.env" || fail "SDK response signing key is invalid"
grep -Eq '^RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY=[A-Za-z0-9_-]{43}$' \
    "$ROOT/public-sdk-config.env" || fail "SDK standby response signing key is invalid"
primary_signing_id="$(awk -F= '/^RAGEAUTH_V2_SIGNING_KEY_ID=/{print $2; exit}' "$ROOT/public-sdk-config.env")"
secondary_signing_id="$(awk -F= '/^RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID=/{print $2; exit}' "$ROOT/public-sdk-config.env")"
printf '%s' "$primary_signing_id" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{7,31}$' ||
    fail "SDK response signing key ID is invalid"
printf '%s' "$secondary_signing_id" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{7,31}$' ||
    fail "SDK standby response signing key ID is invalid"
[ "$primary_signing_id" != "$secondary_signing_id" ] ||
    fail "SDK response signing key IDs must differ"
grep -Eq '^RAGEAUTH_V2_TLS_SPKI_PIN=sha256//[^;[:space:]]+;sha256//[^;[:space:]]+$' \
    "$ROOT/public-sdk-config.env" || fail "SDK TLS pin rotation set is invalid"
if grep -Eqi '(api_secret|admin_key|private_key|password|redis_url|database_uri)' \
    "$ROOT/public-sdk-config.env"; then
    fail "Public SDK configuration contains a secret-bearing field"
fi

rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT HUP INT TERM
docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" config >"$rendered"
[ "$(docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" config --services | wc -l | tr -d ' ')" -eq 18 ] ||
    fail "The isolated Compose project must contain exactly 18 services"
if grep -Eqi '(/opt/authgate|authgate[_-]default|rageauth-v1|172\.(17|18|19|20|21|31)\.)' "$rendered"; then
    fail "The V2 Compose topology references a V1 path, network, or address"
fi
for image in $(docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" config --images | sort -u); do
    printf '%s' "$image" | grep -Eq '^(sha256:|[^[:space:]@]+@sha256:)[0-9a-f]{64}$' ||
        fail "Compose contains a mutable image reference: $image"
    docker image inspect "$image" >/dev/null 2>&1 || fail "Compose image is missing: $image"
done

for specification in \
    "$ROOT/secrets/control|10001:10001" \
    "$ROOT/secrets/frontend|10001:10001" \
    "$ROOT/secrets/gateway|10001:10001" \
    "$ROOT/secrets/core-adapter-a|10001:10001" \
    "$ROOT/secrets/core-adapter-b|10001:10001" \
    "$ROOT/secrets/signer|10001:10001" \
    "$ROOT/secrets/audit|10001:10001" \
    "$ROOT/secrets/public-edge|101:101"; do
    secret_root="${specification%%|*}"
    expected_owner="${specification#*|}"
    [ -d "$secret_root" ] && [ ! -L "$secret_root" ] || fail "Secret root is unsafe: $secret_root"
    assert_owner "$secret_root" "$expected_owner"
    assert_mode "$secret_root" 700
    for secret_file in "$secret_root"/*; do
        [ -e "$secret_file" ] || continue
        assert_file "$secret_file"
        assert_owner "$secret_file" "$expected_owner"
        assert_mode "$secret_file" 400
    done
done
cmp -s "$ROOT/secrets/gateway/V2_SIGNING_SERVICE_SHARED_KEY_B64" \
    "$ROOT/secrets/signer/TRUST_SERVICE_SHARED_KEY_B64" ||
    fail "Gateway and signer authentication keys differ"
cmp -s "$ROOT/secrets/gateway/REMOTE_AUDIT_SHARED_KEY_B64" \
    "$ROOT/secrets/audit/TRUST_SERVICE_SHARED_KEY_B64" ||
    fail "Gateway and audit authentication keys differ"
cmp -s "$ROOT/secrets/gateway/LOG_MONITOR_HASH_KEY" \
    "$ROOT/secrets/audit/TRUST_AUDIT_RECORD_KEY" ||
    fail "Gateway audit-record and collector verification keys differ"
[ -z "$(find "$ROOT/secrets/control" -maxdepth 1 -type f -name '*.input' -print -quit)" ] ||
    fail "A plaintext password input remains in service storage"
openssl verify -CAfile "$ROOT/offline/pki/ca.pem" \
    "$ROOT/offline/pki/postgres-server.pem" \
    "$ROOT/offline/pki/redis-runtime-server.pem" \
    "$ROOT/offline/pki/redis-control-server.pem" \
    "$ROOT/offline/pki/admin-bridge.pem" \
    "$ROOT/offline/pki/core-bridge.pem" \
    "$ROOT/offline/pki/public-edge-active.pem" \
    "$ROOT/offline/pki/public-edge-standby.pem" >/dev/null ||
    fail "Internal PKI verification failed"

for specification in \
    "portal:$ROOT/isolated-portal-edge-nginx.conf:" \
    "public:$ROOT/isolated-public-edge-nginx.conf:$ROOT/secrets/public-edge" \
    "core:$ROOT/isolated-core-bridge-nginx.conf:$ROOT/secrets/core-bridge" \
    "admin:$ROOT/isolated-admin-bridge-nginx.conf:$ROOT/secrets/admin-bridge"
do
    name="${specification%%:*}"
    remainder="${specification#*:}"
    config="${remainder%%:*}"
    secrets="${remainder#*:}"
    set -- docker run --rm --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges \
        --tmpfs /tmp:rw,noexec,nosuid,nodev,size=4m,uid=101,gid=101 \
        --tmpfs /var/cache/nginx:rw,noexec,nosuid,nodev,size=8m,uid=101,gid=101 \
        --user 101:101 -v "$config:/etc/nginx/nginx.conf:ro"
    case "$name" in
        public) set -- "$@" -v "$secrets:/run/rageauth-v2-public-edge:ro" ;;
        core) set -- "$@" -v "$secrets:/run/rageauth-core-bridge:ro" ;;
        admin) set -- "$@" -v "$secrets:/run/rageauth-admin-bridge:ro" ;;
    esac
    "$@" "$(awk -F= '/^V2_RC6_NGINX_IMAGE=/{print $2}' "$COMPOSE_ENV")" nginx -t >/dev/null
done

for file in "$V1_COMPOSE" "$V1_ROOT/.env" \
    "$V1_ROOT/nginx/nginx.conf" "$V1_ROOT/nginx/snippets/locations.conf"; do
    assert_file "$file"
done
v1_backend_container=""
for service in "$V1_BACKEND_SERVICE" "$V1_WORKER_SERVICE" "$V1_FRONTEND_SERVICE" secure-loader-gateway cod-secure-loader-gateway nginx; do
    container="$(docker compose --env-file "$V1_ROOT/.env" -f "$V1_COMPOSE" ps -q "$service")"
    [ -n "$container" ] || fail "V1 service is not running: $service"
    [ "$(docker inspect -f '{{.State.Running}}' "$container")" = true ] ||
        fail "V1 service is stopped: $service"
    if [ "$service" = "$V1_BACKEND_SERVICE" ]; then
        v1_backend_container="$container"
    fi
done
[ -n "$v1_backend_container" ] || fail "V1 backend container was not resolved"
v1_admin_username="$(docker exec "$v1_backend_container" python -c \
    'from authgate import config; print(config.ADMIN_USERNAME, end="")')"
v1_admin_password_hash="$(docker exec "$v1_backend_container" python -c \
    'from authgate import config; print(config.ADMIN_PASSWORD, end="")')"
v2_admin_username="$(awk -F= '
    $1 == "ADMIN_USERNAME" {
        print substr($0, index($0, "=") + 1)
        exit
    }
' "$ROOT/config/backend.env")"
[ -n "$v2_admin_username" ] && [ "$v2_admin_username" = "$v1_admin_username" ] ||
    fail "V1 and V2 admin usernames differ"
[ "$(cat "$ROOT/secrets/control/admin-password-hash")" = "$v1_admin_password_hash" ] ||
    fail "V1 and V2 admin password hashes differ"
unset v1_admin_username v1_admin_password_hash v2_admin_username
curl --fail --silent --show-error --max-time 10 \
    https://api.ragebyte.xyz/api/health >/dev/null || fail "V1 public health failed"
printf 'RageAuth V2 isolated preflight passed. V1 was read only.\n'
