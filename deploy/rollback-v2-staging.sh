#!/bin/sh
set -eu

STAGING_ROOT="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
V1_ENV="$V1_ROOT/.env"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
COMPOSE_FILE="$STAGING_ROOT/docker-compose.v2-staging.yml"
COMPOSE_ENV="$STAGING_ROOT/.env.compose"
UPSTREAM_BEGIN="# BEGIN RAGEAUTH V2 STAGING UPSTREAM"
UPSTREAM_END="# END RAGEAUTH V2 STAGING UPSTREAM"
LOCATION_BEGIN="# BEGIN RAGEAUTH V2 STAGING LOCATION"
LOCATION_END="# END RAGEAUTH V2 STAGING LOCATION"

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

[ "$(id -u)" -eq 0 ] || {
    printf 'ERROR: run this script as root\n' >&2
    exit 1
}

backup_nginx="$(mktemp)"
backup_locations="$(mktemp)"
new_nginx="$(mktemp)"
new_locations="$(mktemp)"
cp -p "$NGINX_CONF" "$backup_nginx"
cp -p "$LOCATIONS_CONF" "$backup_locations"
cleanup() {
    rm -f "$backup_nginx" "$backup_locations" "$new_nginx" "$new_locations"
}
trap cleanup EXIT HUP INT TERM

remove_block \
    "$NGINX_CONF" \
    "$UPSTREAM_BEGIN" \
    "$UPSTREAM_END" >"$new_nginx"
remove_block \
    "$LOCATIONS_CONF" \
    "$LOCATION_BEGIN" \
    "$LOCATION_END" >"$new_locations"

cat "$new_nginx" >"$NGINX_CONF"
cat "$new_locations" >"$LOCATIONS_CONF"

nginx_container="$(
    docker compose \
        --env-file "$V1_ENV" \
        -f "$V1_COMPOSE" \
        ps -q nginx
)"
[ -n "$nginx_container" ] || {
    cat "$backup_nginx" >"$NGINX_CONF"
    cat "$backup_locations" >"$LOCATIONS_CONF"
    printf 'ERROR: the V1 Nginx container is not running\n' >&2
    exit 1
}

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
    printf 'ERROR: rollback Nginx validation failed; original files were restored\n' >&2
    exit 1
fi

if [ -f "$COMPOSE_ENV" ]; then
    docker compose \
        --env-file "$COMPOSE_ENV" \
        -f "$COMPOSE_FILE" \
        down
fi

cleanup
trap - EXIT HUP INT TERM
printf 'V2 staging route and containers removed. V2 state and secrets were preserved.\n'
