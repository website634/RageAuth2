#!/bin/sh
set -eu

PRODUCTION_ROOT="${PRODUCTION_ROOT:-/opt/rageauth-v2-production}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
COMPOSE_FILE="$PRODUCTION_ROOT/docker-compose.v2-production.yml"
COMPOSE_ENV="$PRODUCTION_ROOT/.env.compose"
PREFLIGHT="$PRODUCTION_ROOT/preflight-v2-production.sh"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
V1_ENV="$V1_ROOT/.env"
UPSTREAM_BLOCK="$PRODUCTION_ROOT/nginx-v2-production-upstream.conf"
LOCATION_BLOCK="$PRODUCTION_ROOT/nginx-v2-production-location.conf"
BACKUP_ROOT="$PRODUCTION_ROOT/backups"
UPSTREAM_BEGIN="# BEGIN RAGEAUTH V2 PRODUCTION UPSTREAM"
UPSTREAM_END="# END RAGEAUTH V2 PRODUCTION UPSTREAM"
LOCATION_BEGIN="# BEGIN RAGEAUTH V2 PRODUCTION LOCATION"
LOCATION_END="# END RAGEAUTH V2 PRODUCTION LOCATION"
STAGING_UPSTREAM_BEGIN="# BEGIN RAGEAUTH V2 STAGING UPSTREAM"
STAGING_UPSTREAM_END="# END RAGEAUTH V2 STAGING UPSTREAM"
STAGING_LOCATION_BEGIN="# BEGIN RAGEAUTH V2 STAGING LOCATION"
STAGING_LOCATION_END="# END RAGEAUTH V2 STAGING LOCATION"
EDGE_NETWORK="${V2_EDGE_NETWORK:-rageauth-v2-production-edge}"
EGRESS_NETWORK="${V2_EGRESS_NETWORK:-rageauth-v2-production-egress}"
CORE_NETWORK="${V2_CORE_NETWORK:-rageauth-v2-production-core}"
PUBLIC_V2_URL="${V2_PUBLIC_READY_URL:-https://api.ragebyte.xyz/v2-loader-gateway/health/ready}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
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

check_http_200() {
    label="$1"
    url="$2"
    code="$(
        curl --silent --show-error --output /dev/null \
            --write-out '%{http_code}' \
            --connect-timeout 5 --max-time 15 "$url"
    )"
    [ "$code" = "200" ] || fail "$label returned HTTP $code"
}

strip_route_blocks() {
    file="$1"
    production_begin="$2"
    production_end="$3"
    staging_begin="$4"
    staging_end="$5"
    awk \
        -v production_begin="$production_begin" \
        -v production_end="$production_end" \
        -v staging_begin="$staging_begin" \
        -v staging_end="$staging_end" '
        $0 == production_begin {
            if (removing != "") exit 42
            removing = "production"
            next
        }
        $0 == production_end {
            if (removing != "production") exit 42
            removing = ""
            next
        }
        $0 == staging_begin {
            if (removing != "") exit 42
            removing = "staging"
            next
        }
        $0 == staging_end {
            if (removing != "staging") exit 42
            removing = ""
            next
        }
        !removing { print }
        END { if (removing != "") exit 42 }
    ' "$file"
}

render_active_nginx_config() {
    docker exec \
        "$nginx_container" \
        /docker-entrypoint.d/20-envsubst-on-templates.sh
}

snapshot_v1() {
    output="$1"
    : >"$output"
    for service in \
        authgate-backend \
        authgate-frontend \
        secure-loader-gateway \
        cod-secure-loader-gateway \
        nginx
    do
        container="$(
            docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" \
                ps -q "$service"
        )"
        [ -n "$container" ] || fail "V1 service is missing: $service"
        state="$(
            docker inspect \
                --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
                "$container"
        )"
        [ "$state" = "healthy" ] || [ "$state" = "running" ] ||
            fail "V1 service $service is $state"
        printf '%s=%s\n' "$service" "$container" >>"$output"
    done
}

assert_v1_unchanged() {
    before="$1"
    after="$2"
    snapshot_v1 "$after"
    cmp -s "$before" "$after" ||
        fail "A V1 container changed identity during V2 deployment"
}

ensure_network() {
    name="$1"
    subnet="$2"
    internal="$3"
    if docker network inspect "$name" >/dev/null 2>&1; then
        actual_subnet="$(
            docker network inspect \
                --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$name"
        )"
        actual_internal="$(
            docker network inspect --format '{{.Internal}}' "$name"
        )"
        [ "$actual_subnet" = "$subnet" ] ||
            fail "Existing network $name uses unexpected subnet $actual_subnet"
        [ "$actual_internal" = "$internal" ] ||
            fail "Existing network $name has unexpected internal=$actual_internal"
        return
    fi
    if [ "$internal" = "true" ]; then
        docker network create \
            --driver bridge --internal --subnet "$subnet" "$name" >/dev/null
    else
        docker network create \
            --driver bridge --subnet "$subnet" "$name" >/dev/null
    fi
}

wait_healthy() {
    container="$1"
    remaining=120
    while [ "$remaining" -gt 0 ]; do
        state="$(
            docker inspect \
                --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
                "$container" 2>/dev/null || true
        )"
        [ "$state" = "healthy" ] && return
        [ "$state" = "unhealthy" ] &&
            fail "$container became unhealthy"
        sleep 2
        remaining=$((remaining - 2))
    done
    fail "$container did not become healthy within 120 seconds"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -x "$PREFLIGHT" ] || fail "Production preflight script is missing"
[ -f "$NGINX_CONF" ] || fail "Missing V1 nginx.conf"
[ -f "$LOCATIONS_CONF" ] || fail "Missing V1 locations.conf"
[ -f "$UPSTREAM_BLOCK" ] || fail "Missing V2 production upstream block"
[ -f "$LOCATION_BLOCK" ] || fail "Missing V2 production location block"

"$PREFLIGHT"
configured_edge_network="$(read_env_value "$COMPOSE_ENV" V2_EDGE_NETWORK)"
configured_egress_network="$(read_env_value "$COMPOSE_ENV" V2_EGRESS_NETWORK)"
configured_core_network="$(read_env_value "$COMPOSE_ENV" V2_CORE_NETWORK)"
[ -z "$configured_edge_network" ] || EDGE_NETWORK="$configured_edge_network"
[ -z "$configured_egress_network" ] ||
    EGRESS_NETWORK="$configured_egress_network"
[ -z "$configured_core_network" ] || CORE_NETWORK="$configured_core_network"
check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health

v1_before="$(mktemp)"
v1_after="$(mktemp)"
snapshot_v1 "$v1_before"
nginx_container="$(sed -n 's/^nginx=//p' "$v1_before")"
[ -n "$nginx_container" ] || fail "Could not identify the V1 Nginx container"

timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
backup_dir="$BACKUP_ROOT/nginx-$timestamp"
umask 077
install -d -m 0700 "$backup_dir"
cp -p "$NGINX_CONF" "$backup_dir/nginx.conf"
cp -p "$LOCATIONS_CONF" "$backup_dir/locations.conf"

base_nginx="$(mktemp)"
base_locations="$(mktemp)"
new_nginx="$(mktemp)"
new_locations="$(mktemp)"
connected_nginx=0
route_changed=0
prior_a_image="$(
    docker inspect --format '{{.Config.Image}}' \
        rageauth-v2-production-gateway-a 2>/dev/null || true
)"
prior_b_image="$(
    docker inspect --format '{{.Config.Image}}' \
        rageauth-v2-production-gateway-b 2>/dev/null || true
)"
prior_adapter_a_image="$(
    docker inspect --format '{{.Config.Image}}' \
        rageauth-v2-production-core-adapter-a 2>/dev/null || true
)"
prior_adapter_b_image="$(
    docker inspect --format '{{.Config.Image}}' \
        rageauth-v2-production-core-adapter-b 2>/dev/null || true
)"
if [ -n "$prior_a_image" ] || [ -n "$prior_b_image" ] ||
   [ -n "$prior_adapter_a_image" ] || [ -n "$prior_adapter_b_image" ]; then
    [ -n "$prior_a_image" ] && [ -n "$prior_b_image" ] &&
    [ -n "$prior_adapter_a_image" ] && [ -n "$prior_adapter_b_image" ] ||
        fail "The existing V2 deployment is missing a gateway or core-adapter replica"
    [ "$prior_a_image" = "$prior_b_image" ] &&
    [ "$prior_a_image" = "$prior_adapter_a_image" ] &&
    [ "$prior_a_image" = "$prior_adapter_b_image" ] ||
        fail "The existing V2 services use different images"
fi
prior_image="$prior_a_image"

cleanup() {
    rm -f \
        "$v1_before" "$v1_after" \
        "$base_nginx" "$base_locations" \
        "$new_nginx" "$new_locations"
}

rollback_on_failure() {
    status="$?"
    trap - EXIT HUP INT TERM
    if [ "$route_changed" -eq 1 ]; then
        cp -p "$backup_dir/nginx.conf" "$NGINX_CONF"
        cp -p "$backup_dir/locations.conf" "$LOCATIONS_CONF"
        render_active_nginx_config >/dev/null 2>&1 || true
        docker exec "$nginx_container" nginx -t >/dev/null 2>&1 || true
        docker exec "$nginx_container" nginx -s reload >/dev/null 2>&1 || true
    fi
    if [ -n "$prior_image" ]; then
        V2_GATEWAY_IMAGE="$prior_image" \
            docker compose \
                --env-file "$COMPOSE_ENV" \
                -f "$COMPOSE_FILE" \
                up -d --no-build --pull never \
                >/dev/null 2>&1 || true
    else
        docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" down \
            >/dev/null 2>&1 || true
    fi
    if [ "$connected_nginx" -eq 1 ]; then
        docker network disconnect "$EDGE_NETWORK" "$nginx_container" \
            >/dev/null 2>&1 || true
    fi
    cleanup
    exit "$status"
}
trap rollback_on_failure EXIT HUP INT TERM

ensure_network "$EDGE_NETWORK" 172.31.240.0/28 true
ensure_network "$EGRESS_NETWORK" 172.31.241.0/28 false
ensure_network "$CORE_NETWORK" 172.31.242.0/28 true

docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    up -d --no-deps --no-build --pull never core-adapter-a
wait_healthy rageauth-v2-production-core-adapter-a
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    up -d --no-deps --no-build --pull never gateway-a
wait_healthy rageauth-v2-production-gateway-a
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    up -d --no-deps --no-build --pull never core-adapter-b
wait_healthy rageauth-v2-production-core-adapter-b
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    up -d --no-deps --no-build --pull never gateway-b
wait_healthy rageauth-v2-production-gateway-b

if ! docker inspect \
    --format '{{json .NetworkSettings.Networks}}' "$nginx_container" |
    grep -Fq "\"$EDGE_NETWORK\""
then
    docker network connect \
        --ip 172.31.240.2 "$EDGE_NETWORK" "$nginx_container"
    connected_nginx=1
fi

strip_route_blocks \
    "$NGINX_CONF" \
    "$UPSTREAM_BEGIN" "$UPSTREAM_END" \
    "$STAGING_UPSTREAM_BEGIN" "$STAGING_UPSTREAM_END" \
    >"$base_nginx" ||
    fail "Existing V2 upstream route markers are malformed"
strip_route_blocks \
    "$LOCATIONS_CONF" \
    "$LOCATION_BEGIN" "$LOCATION_END" \
    "$STAGING_LOCATION_BEGIN" "$STAGING_LOCATION_END" \
    >"$base_locations" ||
    fail "Existing V2 location route markers are malformed"

awk -v block="$UPSTREAM_BLOCK" '
    !inserted && /^map \$HTTPS_ENABLED / {
        while ((getline line < block) > 0) print line
        close(block)
        print ""
        inserted = 1
    }
    { print }
    END { if (!inserted) exit 42 }
' "$base_nginx" >"$new_nginx" ||
    fail "Could not find the Nginx upstream insertion point"

awk -v block="$LOCATION_BLOCK" '
    !inserted && /^location \/ \{$/ {
        while ((getline line < block) > 0) print line
        close(block)
        print ""
        inserted = 1
    }
    { print }
    END { if (!inserted) exit 42 }
' "$base_locations" >"$new_locations" ||
    fail "Could not find the Nginx location insertion point"

cat "$new_nginx" >"$NGINX_CONF"
cat "$new_locations" >"$LOCATIONS_CONF"
route_changed=1
render_active_nginx_config
docker exec "$nginx_container" nginx -t
docker exec "$nginx_container" nginx -s reload

check_http_200 v2_ready "$PUBLIC_V2_URL"
check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health
assert_v1_unchanged "$v1_before" "$v1_after"

printf '%s\n' "$backup_dir" >"$PRODUCTION_ROOT/.last-production-backup"
route_changed=0
cleanup
trap - EXIT HUP INT TERM
printf 'RageAuth V2 production deployed side by side.\n'
printf 'V1 container identities and all three V1 health endpoints are unchanged.\n'
printf 'Nginx backup: %s\n' "$backup_dir"
