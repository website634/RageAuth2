#!/bin/sh
set -eu

ROOT="${SINGLE_HOST_ROOT:-/opt/rageauth-v2-single-host}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
STAGING_ROOT="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
COMPOSE_FILE="$ROOT/docker-compose.v2-single-host.yml"
COMPOSE_ENV="$ROOT/.env.compose"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
V1_ENV="$V1_ROOT/.env"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
BACKUP_ROOT="$ROOT/backups"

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
        END { gsub(/\r$/, "", value); print value }
    ' "$file"
}

check_http_200() {
    label="$1"
    url="$2"
    code="$(
        curl --silent --show-error --output /dev/null \
            --write-out '%{http_code}' --connect-timeout 5 --max-time 20 "$url"
    )"
    [ "$code" = 200 ] || fail "$label returned HTTP $code"
}

snapshot_v1() {
    output="$1"
    : >"$output"
    for service in \
        authgate-backend authgate-frontend secure-loader-gateway \
        cod-secure-loader-gateway nginx
    do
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
        printf '%s=%s\n' "$service" "$container" >>"$output"
    done
}

render_nginx() {
    docker exec "$nginx_container" \
        /docker-entrypoint.d/20-envsubst-on-templates.sh
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -f "$ROOT/.last-single-host-backup" ] || fail "No single-host rollback snapshot is recorded"
backup_dir="$(cat "$ROOT/.last-single-host-backup")"
case "$backup_dir" in
    "$BACKUP_ROOT"/nginx-*) ;;
    *) fail "Recorded rollback path is outside the V2 backup root" ;;
esac
[ -d "$backup_dir" ] && [ ! -L "$backup_dir" ] || fail "Rollback directory is invalid"
[ "$(stat -c %U:%G "$backup_dir")" = root:root ] || fail "Rollback directory has unsafe ownership"
for file in nginx.conf locations.conf prior-image staging-was-running; do
    [ -f "$backup_dir/$file" ] && [ ! -L "$backup_dir/$file" ] ||
        fail "Rollback snapshot is incomplete: $file"
done

v1_before="$(mktemp)"
v1_after="$(mktemp)"
current_nginx="$(mktemp)"
current_locations="$(mktemp)"
cleanup() {
    rm -f "$v1_before" "$v1_after" "$current_nginx" "$current_locations"
}
trap cleanup EXIT HUP INT TERM
snapshot_v1 "$v1_before"
nginx_container="$(sed -n 's/^nginx=//p' "$v1_before")"
[ -n "$nginx_container" ] || fail "Could not identify V1 Nginx"
cp -p "$NGINX_CONF" "$current_nginx"
cp -p "$LOCATIONS_CONF" "$current_locations"

prior_image="$(cat "$backup_dir/prior-image")"
staging_was_running="$(cat "$backup_dir/staging-was-running")"
current_image="$(docker inspect --format '{{.Config.Image}}' rageauth-v2-single-host-gateway-a 2>/dev/null || true)"
if [ -n "$prior_image" ]; then
    printf '%s' "$prior_image" |
        grep -Eq '^sha256:[0-9a-f]{64}$' ||
        fail "Recorded prior image is malformed"
    V2_GATEWAY_IMAGE="$prior_image" docker compose \
        --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
        up -d --no-build --pull never
elif [ "$staging_was_running" = 1 ] &&
     [ -f "$STAGING_ROOT/docker-compose.v2-staging.yml" ] &&
     [ -f "$STAGING_ROOT/.env.compose" ]
then
    docker compose --env-file "$STAGING_ROOT/.env.compose" \
        -f "$STAGING_ROOT/docker-compose.v2-staging.yml" start
fi

cp -p "$backup_dir/nginx.conf" "$NGINX_CONF"
cp -p "$backup_dir/locations.conf" "$LOCATIONS_CONF"
if ! render_nginx ||
   ! docker exec "$nginx_container" nginx -t ||
   ! docker exec "$nginx_container" nginx -s reload
then
    cp -p "$current_nginx" "$NGINX_CONF"
    cp -p "$current_locations" "$LOCATIONS_CONF"
    render_nginx >/dev/null 2>&1 || true
    docker exec "$nginx_container" nginx -t >/dev/null 2>&1 || true
    docker exec "$nginx_container" nginx -s reload >/dev/null 2>&1 || true
    if [ -n "$current_image" ]; then
        V2_GATEWAY_IMAGE="$current_image" docker compose \
            --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
            up -d --no-build --pull never >/dev/null 2>&1 || true
    fi
    fail "Rollback Nginx validation failed; active configuration was restored"
fi

if [ -z "$prior_image" ]; then
    docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" down
    edge_network="$(read_env_value "$COMPOSE_ENV" V2_EDGE_NETWORK)"
    docker network disconnect "$edge_network" "$nginx_container" >/dev/null 2>&1 || true
fi

check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health
snapshot_v1 "$v1_after"
cmp -s "$v1_before" "$v1_after" ||
    fail "A V1 container changed identity during rollback"

cleanup
trap - EXIT HUP INT TERM
printf 'V2 single-host deployment rolled back to the exact prior Nginx state.\n'
printf 'V1 remained healthy and was not restarted.\n'
