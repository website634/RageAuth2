#!/bin/sh
set -eu
umask 077

PRIMARY_ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated}"
R6_ROOT="${V2_R6_ROOT:-$PRIMARY_ROOT/applications/r6}"
COMPOSE_FILE="$R6_ROOT/docker-compose.v2-r6.yml"
COMPOSE_ENV="$R6_ROOT/.env.compose"
PRIMARY_COMPOSE="$PRIMARY_ROOT/docker-compose.v2-isolated.yml"
PRIMARY_ENV="$PRIMARY_ROOT/.env.compose"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
V1_ENV="$V1_ROOT/.env"
V1_COMPOSE="${V1_COMPOSE:-$V1_ROOT/docker-compose.yaml}"
APPLICATION_ID="b80cfdd1-65d7-4c82-8c39-42331220304a"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

create_network() {
    name="$1"
    subnet="$2"
    if docker network inspect "$name" >/dev/null 2>&1; then
        actual_subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$name")"
        actual_internal="$(docker network inspect -f '{{.Internal}}' "$name")"
        [ "$actual_subnet" = "$subnet" ] && [ "$actual_internal" = true ] ||
            fail "Existing network differs from the reviewed topology: $name"
        return
    fi
    docker network create --driver bridge --subnet "$subnet" --internal \
        --opt com.docker.network.bridge.enable_icc=true "$name" >/dev/null
}

compose() {
    docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" "$@"
}

primary_compose() {
    docker compose --env-file "$PRIMARY_ENV" -f "$PRIMARY_COMPOSE" "$@"
}

wait_service() {
    service="$1"
    expected="$2"
    attempts=0
    while [ "$attempts" -lt 72 ]; do
        container="$(compose ps -aq "$service")"
        if [ -n "$container" ]; then
            state="$(docker inspect -f '{{.State.Status}}' "$container")"
            health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$container")"
            if [ "$expected" = completed ] && [ "$state" = exited ] &&
                [ "$(docker inspect -f '{{.State.ExitCode}}' "$container")" -eq 0 ]; then
                return
            fi
            if [ "$expected" = healthy ] && [ "$state" = running ] &&
                [ "$health" = healthy ]; then
                return
            fi
        fi
        attempts=$((attempts + 1))
        sleep 5
    done
    compose ps >&2 || true
    compose logs --tail 100 "$service" >&2 || true
    fail "R6 V2 service did not reach $expected: $service"
}

wait_primary_service() {
    service="$1"
    attempts=0
    while [ "$attempts" -lt 48 ]; do
        container="$(primary_compose ps -q "$service")"
        health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' \
            "$container" 2>/dev/null || true)"
        [ "$health" = healthy ] && return
        attempts=$((attempts + 1))
        sleep 5
    done
    fail "Primary V2 service did not remain healthy: $service"
}

assert_container_healthy() {
    container="$1"
    health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        "$container" 2>/dev/null || true)"
    case "$health" in healthy|running) ;;
        *) fail "Existing service is not healthy: $container" ;;
    esac
}

env_csv_contains() {
    path="$1"
    key="$2"
    expected="$3"
    awk -F= -v key="$key" -v expected="$expected" '
        $1 == key {
            count++
            values = substr($0, index($0, "=") + 1)
            size = split(values, parts, ",")
            for (part = 1; part <= size; part++) {
                if (parts[part] == expected) found = 1
            }
        }
        END { exit !(count == 1 && found == 1) }
    ' "$path"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk cat cmp curl docker grep id mktemp python3 rm sha256sum sleep stat; do
    require_command "$command"
done
for path in \
    "$COMPOSE_FILE" "$COMPOSE_ENV" "$PRIMARY_COMPOSE" "$PRIMARY_ENV" \
    "$V1_COMPOSE" "$V1_ENV" "$R6_ROOT/activate-v2-r6-domain-route.sh" \
    "$PRIMARY_ROOT/secrets/control/scoped-admin-accounts.json" \
    "$R6_ROOT/secrets/control/scoped-admin-accounts.json"
do
    [ -f "$path" ] && [ ! -L "$path" ] || fail "Required deployment file is missing: $path"
done
[ "$(stat -c '%u:%g:%a' "$R6_ROOT/secrets/control/scoped-admin-accounts.json")" = \
    "10001:10001:400" ] || fail "Scoped administrator file permissions are invalid"
[ "$(stat -c '%u:%g:%a' "$PRIMARY_ROOT/secrets/control/scoped-admin-accounts.json")" = \
    "10001:10001:400" ] || fail "Primary scoped administrator file permissions are invalid"
grep -Fqx \
    'V2_SCOPED_ADMIN_ACCOUNTS_FILE=/run/rageauth-v2-control-secrets/scoped-admin-accounts.json' \
    "$PRIMARY_ROOT/config/backend.env" ||
    fail "Scoped administrator login store is not bound to the primary V2 control plane"
env_csv_contains "$PRIMARY_ROOT/config/backend.env" \
    LICENSE_GATE_ALLOWED_APPLICATION_IDS "$APPLICATION_ID" ||
    fail "R6 license gate is not enabled on the primary V2 control plane"
grep -Fqx \
    'V2_SCOPED_ADMIN_ACCOUNTS_FILE=/run/rageauth-v2-r6-control-secrets/scoped-admin-accounts.json' \
    "$R6_ROOT/config/backend.env" ||
    fail "Scoped administrator store is not bound to the R6 control plane"
grep -Fqx \
    "LICENSE_GATE_ALLOWED_APPLICATION_IDS=$APPLICATION_ID" \
    "$R6_ROOT/config/backend.env" ||
    fail "R6 license gate is not enabled on the R6 control plane"
if ! python3 - "$R6_ROOT/secrets/control/scoped-admin-accounts.json" "$APPLICATION_ID" <<'PY'
import json
import sys
from pathlib import Path
from uuid import UUID

document = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if set(document) != {"version", "administrators"} or document["version"] not in {1, 2}:
    raise SystemExit("invalid scoped administrator document")
if not isinstance(document["administrators"], list) or len(document["administrators"]) > 32:
    raise SystemExit("invalid scoped administrator collection")
for account in document["administrators"]:
    if document["version"] == 1:
        application_ids = [account.get("application_id")]
    else:
        application_ids = account.get("application_ids")
    if (
        not isinstance(application_ids, list)
        or not application_ids
        or len(application_ids) > 16
        or any(not isinstance(value, str) for value in application_ids)
    ):
        raise SystemExit("invalid scoped administrator applications")
    if application_ids != sorted(set(application_ids)):
        raise SystemExit("scoped administrator applications must be unique and sorted")
    if any(str(UUID(value)) != value.lower() for value in application_ids):
        raise SystemExit("invalid scoped administrator application ID")
    if sys.argv[2] not in application_ids:
        raise SystemExit("cross-application scoped administrator")
    if not str(account.get("password_hash", "")).startswith(("$argon2id$", "$2")):
        raise SystemExit("invalid scoped administrator hash")
PY
then
    fail "Scoped administrator file validation failed"
fi
[ "$(cat "$R6_ROOT/identity/application-id")" = "$APPLICATION_ID" ] ||
    fail "R6 application identity is invalid"
grep -Fq 'v2-r6-public:' "$PRIMARY_COMPOSE" ||
    fail "Primary V2 compose file does not include the R6 edge network"
grep -Fq "$APPLICATION_ID/v2/" "$PRIMARY_ROOT/isolated-portal-edge-nginx.conf" ||
    fail "Primary V2 portal does not contain the R6 route"
grep -Fq '/v2-r6-loader-gateway/' "$PRIMARY_ROOT/isolated-public-edge-nginx.conf" ||
    fail "Primary V2 public edge does not contain the R6 gateway route"
grep -Fq 'allow 10.66.6.8;' "$PRIMARY_ROOT/isolated-core-bridge-nginx.conf" ||
    fail "Primary V2 core bridge does not allow the R6 adapter boundary"
grep -Fq 'allow 10.66.6.9;' "$PRIMARY_ROOT/isolated-core-bridge-nginx.conf" ||
    fail "Primary V2 core bridge does not allow the second R6 adapter boundary"

for container in \
    docker-authgate-backend-1 docker-authgate-background-worker-1 \
    docker-authgate-frontend-1 docker-secure-loader-gateway-1 \
    docker-cod-secure-loader-gateway-1 rageauth-v2-isolated-backend \
    rageauth-v2-isolated-gateway-a rageauth-v2-isolated-gateway-b
do
    assert_container_healthy "$container"
done

v1_compose_hash="$(sha256sum /opt/authgate/docker/docker-compose.yaml | awk '{print $1}')"
v1_env_hash="$(sha256sum /opt/authgate/docker/.env | awk '{print $1}')"

create_network rageauth-v2-r6-public 10.68.0.0/28
create_network rageauth-v2-r6-gateway-core 10.68.3.0/28
create_network rageauth-v2-r6-trust 10.68.4.0/28
create_network rageauth-v2-r6-admin 10.68.5.0/28
create_network rageauth-v2-r6-runtime-data 10.68.8.0/28

primary_compose up -d --no-deps --no-build --pull never --force-recreate \
    backend-v2 portal-edge public-edge core-bridge >/dev/null
for service in backend-v2 portal-edge public-edge core-bridge; do
    wait_primary_service "$service"
done

compose config --quiet
compose up -d --no-build --pull never
wait_service bootstrap-r6 completed
wait_service export-r6 completed
for service in \
    redis-runtime-r6 backend-r6 admin-bridge-r6 signer-r6 audit-r6 \
    core-adapter-r6-a core-adapter-r6-b gateway-r6-a gateway-r6-b
do
    wait_service "$service" healthy
done

V2_RC6_ROOT="$PRIMARY_ROOT" V2_R6_ROOT="$R6_ROOT" \
    V1_ROOT="$V1_ROOT" V1_COMPOSE="$V1_COMPOSE" \
    "$R6_ROOT/activate-v2-r6-domain-route.sh"

curl --fail --silent --show-error --max-time 10 \
    --cacert "$PRIMARY_ROOT/v2-public-edge-ca.pem" \
    https://91.208.206.112:8444/v2-r6-loader-gateway/health/ready >/dev/null ||
    fail "R6 public gateway health failed"
[ "$(curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}' \
    --cacert "$PRIMARY_ROOT/v2-public-edge-ca.pem" \
    https://91.208.206.112:8444/v2-r6-loader-gateway/admin)" = 404 ] ||
    fail "R6 public gateway exposed its admin boundary"

postgres="$(primary_compose ps -q postgres-v2)"
application_row="$(docker exec "$postgres" psql -X -v ON_ERROR_STOP=1 \
    -U rageauth_v2 -d rageauth_v2 -Atc \
    "SELECT id || '|' || name FROM application WHERE id = '$APPLICATION_ID';")"
[ "$application_row" = "$APPLICATION_ID|R6" ] ||
    fail "R6 application was not created in the isolated V2 database"

primary_backend="$(primary_compose ps -q backend-v2)"
[ -n "$primary_backend" ] || fail "Primary V2 backend container is missing"
token="$(docker exec "$primary_backend" python -c '
from datetime import timedelta

from authgate.config import ADMIN_USERNAME, ENVIRONMENT, V2_CONTROL_PLANE_ENABLED
from authgate.entrypoints.fastapi.api.ui_admin.dependencies.auth import create_access_token

if ENVIRONMENT != "production" or not V2_CONTROL_PLANE_ENABLED:
    raise SystemExit("deployment probe tokens require the production V2 control plane")
print(create_access_token({"sub": ADMIN_USERNAME}, timedelta(seconds=60)))
')" || fail "Could not issue the ephemeral V2 administrator probe token"
printf '%s' "$token" | grep -Eq '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$' ||
    fail "The ephemeral V2 administrator probe token is malformed"
auth_header="$(mktemp /run/rageauth-v2-r6-auth-header.XXXXXX)"
printf 'Authorization: Bearer %s\n' "$token" >"$auth_header"
curl --fail --silent --show-error --max-time 20 \
    -H 'Host: api.ragebyte.xyz' -H "@$auth_header" \
    "http://10.66.0.3:8080/v2-control-api/ui/admin/applications/$APPLICATION_ID/v2/overview" >/dev/null ||
    {
        rm -f "$auth_header"
        fail "R6 V2 portal gateway control failed"
    }
rm -f "$auth_header"
unset token

[ "$(sha256sum /opt/authgate/docker/docker-compose.yaml | awk '{print $1}')" = "$v1_compose_hash" ] &&
    [ "$(sha256sum /opt/authgate/docker/.env | awk '{print $1}')" = "$v1_env_hash" ] ||
    fail "V1 configuration changed during the R6 V2 deployment"
for container in \
    docker-authgate-backend-1 docker-authgate-background-worker-1 \
    docker-authgate-frontend-1 docker-secure-loader-gateway-1 \
    docker-cod-secure-loader-gateway-1 rageauth-v2-isolated-backend \
    rageauth-v2-isolated-gateway-a rageauth-v2-isolated-gateway-b
do
    assert_container_healthy "$container"
done

curl --fail --silent --show-error --max-time 15 \
    https://api.ragebyte.xyz/api/health >/dev/null ||
    fail "V1 backend health regressed after R6 domain activation"
curl --fail --silent --show-error --max-time 15 \
    https://api.ragebyte.xyz/loader-gateway/health >/dev/null ||
    fail "V1 primary gateway health regressed after R6 domain activation"
curl --fail --silent --show-error --max-time 15 \
    https://api.ragebyte.xyz/cod-loader-gateway/health >/dev/null ||
    fail "V1 COD gateway health regressed after R6 domain activation"
curl --fail --silent --show-error --max-time 15 \
    https://api.ragebyte.xyz/v2-loader-gateway/health/ready >/dev/null ||
    fail "Primary V2 gateway health regressed after R6 domain activation"
curl --fail --silent --show-error --max-time 15 \
    https://api.ragebyte.xyz/v2-cod-loader-gateway/health/ready >/dev/null ||
    fail "COD V2 gateway health regressed after R6 domain activation"

printf 'R6 V2 application and isolated API gateway are live and healthy.\n'
printf 'Application ID: %s\n' "$APPLICATION_ID"
printf 'Public gateway: https://api.ragebyte.xyz/v2-r6-loader-gateway\n'
