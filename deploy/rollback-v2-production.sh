#!/bin/sh
set -eu

PRODUCTION_ROOT="${PRODUCTION_ROOT:-/opt/rageauth-v2-production}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
COMPOSE_FILE="$PRODUCTION_ROOT/docker-compose.v2-production.yml"
COMPOSE_ENV="$PRODUCTION_ROOT/.env.compose"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
V1_ENV="$V1_ROOT/.env"
EDGE_NETWORK="${V2_EDGE_NETWORK:-rageauth-v2-production-edge}"
UPSTREAM_BEGIN="# BEGIN RAGEAUTH V2 PRODUCTION UPSTREAM"
UPSTREAM_END="# END RAGEAUTH V2 PRODUCTION UPSTREAM"
LOCATION_BEGIN="# BEGIN RAGEAUTH V2 PRODUCTION LOCATION"
LOCATION_END="# END RAGEAUTH V2 PRODUCTION LOCATION"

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

remove_block() {
    file="$1"
    begin="$2"
    end="$3"
    awk -v begin="$begin" -v end="$end" '
        $0 == begin { removing = 1; next }
        $0 == end { removing = 0; next }
        !removing { print }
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

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
configured_edge_network="$(read_env_value "$COMPOSE_ENV" V2_EDGE_NETWORK)"
[ -z "$configured_edge_network" ] || EDGE_NETWORK="$configured_edge_network"
nginx_container="$(
    docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q nginx
)"
[ -n "$nginx_container" ] || fail "The V1 Nginx container is not running"

backup_nginx="$(mktemp)"
backup_locations="$(mktemp)"
new_nginx="$(mktemp)"
new_locations="$(mktemp)"
cp -p "$NGINX_CONF" "$backup_nginx"
cp -p "$LOCATIONS_CONF" "$backup_locations"
cleanup() {
    rm -f \
        "$backup_nginx" "$backup_locations" "$new_nginx" "$new_locations"
}
trap cleanup EXIT HUP INT TERM

remove_block "$NGINX_CONF" "$UPSTREAM_BEGIN" "$UPSTREAM_END" >"$new_nginx"
remove_block \
    "$LOCATIONS_CONF" "$LOCATION_BEGIN" "$LOCATION_END" >"$new_locations"
cat "$new_nginx" >"$NGINX_CONF"
cat "$new_locations" >"$LOCATIONS_CONF"

render_active_nginx_config() {
    docker exec \
        "$nginx_container" \
        /docker-entrypoint.d/20-envsubst-on-templates.sh
}

if ! render_active_nginx_config ||
    ! docker exec "$nginx_container" nginx -t ||
    ! docker exec "$nginx_container" nginx -s reload
then
    cat "$backup_nginx" >"$NGINX_CONF"
    cat "$backup_locations" >"$LOCATIONS_CONF"
    render_active_nginx_config
    docker exec "$nginx_container" nginx -t
    docker exec "$nginx_container" nginx -s reload
    fail "Rollback validation failed; the original V1 configuration was restored"
fi

check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health

docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    down
docker network disconnect "$EDGE_NETWORK" "$nginx_container" \
    >/dev/null 2>&1 || true

cleanup
trap - EXIT HUP INT TERM
printf 'V2 production route and containers removed.\n'
printf 'V1 remains healthy and was not restarted.\n'
