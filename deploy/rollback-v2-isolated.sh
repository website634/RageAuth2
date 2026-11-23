#!/bin/sh
set -eu
umask 077

ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
V1_COMPOSE="${V1_COMPOSE:-}"
V1_ENV="$V1_ROOT/.env"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
COMPOSE_FILE="$ROOT/docker-compose.v2-isolated.yml"
COMPOSE_ENV="$ROOT/.env.compose"
BACKUP="${V2_RC6_ROLLBACK_BACKUP:-}"
STOP_STACK="${V2_RC6_STOP_STACK_ON_ROLLBACK:-true}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in cp curl docker find id install mktemp mv rm sort stat tail; do
    require_command "$command"
done
case "$STOP_STACK" in true|false) ;; *) fail "V2_RC6_STOP_STACK_ON_ROLLBACK must be true or false" ;; esac
if [ -z "$V1_COMPOSE" ]; then
    if [ -f "$V1_ROOT/docker-compose.yaml" ] && [ ! -L "$V1_ROOT/docker-compose.yaml" ]; then
        V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
    elif [ -f "$V1_ROOT/docker-compose.yml" ] && [ ! -L "$V1_ROOT/docker-compose.yml" ]; then
        V1_COMPOSE="$V1_ROOT/docker-compose.yml"
    else
        fail "V1 Compose file could not be resolved"
    fi
fi
if [ -z "$BACKUP" ]; then
    BACKUP="$(find "$ROOT/backups" -mindepth 1 -maxdepth 1 -type d -name 'nginx-*' -print | sort | tail -n 1)"
fi
case "$BACKUP" in "$ROOT"/backups/nginx-*) ;; *) fail "Rollback backup path is outside the V2 backup root" ;; esac
for file in "$BACKUP/nginx.conf" "$BACKUP/locations.conf" "$NGINX_CONF" "$LOCATIONS_CONF"; do
    [ -f "$file" ] && [ ! -L "$file" ] || fail "Rollback file is missing or unsafe: $file"
done
nginx_container="$(docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q nginx)"
[ -n "$nginx_container" ] || fail "V1 Nginx is not running"

current_nginx="$(mktemp)"
current_locations="$(mktemp)"
cp -p "$NGINX_CONF" "$current_nginx"
cp -p "$LOCATIONS_CONF" "$current_locations"
modified=0
restore_on_failure() {
    status="$?"
    trap - EXIT HUP INT TERM
    if [ "$status" -ne 0 ] && [ "$modified" -eq 1 ]; then
        cp -p "$current_nginx" "$NGINX_CONF"
        cp -p "$current_locations" "$LOCATIONS_CONF"
        docker exec "$nginx_container" nginx -t >/dev/null 2>&1 || true
        docker exec "$nginx_container" nginx -s reload >/dev/null 2>&1 || true
        printf 'Rollback failed; the pre-rollback Nginx configuration was restored.\n' >&2
    fi
    rm -f "$current_nginx" "$current_locations"
    exit "$status"
}
trap restore_on_failure EXIT
trap 'exit 130' HUP INT TERM

nginx_next="$NGINX_CONF.rollback.$$"
locations_next="$LOCATIONS_CONF.rollback.$$"
install -o "$(stat -c '%u' "$NGINX_CONF")" -g "$(stat -c '%g' "$NGINX_CONF")" \
    -m "$(stat -c '%a' "$NGINX_CONF")" "$BACKUP/nginx.conf" "$nginx_next"
install -o "$(stat -c '%u' "$LOCATIONS_CONF")" -g "$(stat -c '%g' "$LOCATIONS_CONF")" \
    -m "$(stat -c '%a' "$LOCATIONS_CONF")" "$BACKUP/locations.conf" "$locations_next"
modified=1
mv -f "$nginx_next" "$NGINX_CONF"
mv -f "$locations_next" "$LOCATIONS_CONF"
docker exec "$nginx_container" nginx -t
docker exec "$nginx_container" nginx -s reload

curl --fail --silent --show-error --max-time 15 https://api.ragebyte.xyz/api/health >/dev/null
curl --fail --silent --show-error --max-time 15 https://api.ragebyte.xyz/loader-gateway/health >/dev/null
curl --fail --silent --show-error --max-time 15 https://api.ragebyte.xyz/cod-loader-gateway/health >/dev/null
curl --fail --silent --show-error --max-time 15 https://api.ragebyte.xyz/v2-loader-gateway/health >/dev/null
docker network disconnect rageauth-v2-isolated-public "$nginx_container" >/dev/null 2>&1 || true
if [ "$STOP_STACK" = true ]; then
    docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" down --remove-orphans
fi
modified=0
trap - EXIT HUP INT TERM
rm -f "$current_nginx" "$current_locations"
printf 'RageAuth V2 isolated route was rolled back; V1 and the prior V2 route are healthy.\n'
