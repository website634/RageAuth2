#!/bin/sh
set -eu
umask 077

ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated-rc7-final}"
R6_ROOT="${V2_R6_ROOT:-$ROOT/applications/r6}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
V1_ENV="$V1_ROOT/.env"
V1_COMPOSE="${V1_COMPOSE:-$V1_ROOT/docker-compose.yaml}"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
UPSTREAM_BLOCK="$ROOT/nginx-v2-isolated-upstream.conf"
LOCATION_BLOCK="$ROOT/nginx-v2-isolated-location.conf"
BACKUP_ROOT="$R6_ROOT/backups/domain-route"
PUBLIC_BASE_URL="https://api.ragebyte.xyz/v2-r6-loader-gateway"
NETWORK="rageauth-v2-r6-public"
NETWORK_IP="10.68.0.2"
NGINX_CONTAINER=""
BACKUP=""
CONNECTED=0
MODIFIED=0
BASE_NGINX=""
BASE_LOCATIONS=""
NEW_NGINX=""
NEW_LOCATIONS=""

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

replace_bind_mount_content() {
    source="$1"
    target="$2"
    [ -f "$source" ] && [ ! -L "$source" ] &&
        [ -f "$target" ] && [ ! -L "$target" ] || return 1
    before="$(stat -c '%d:%i' "$target")"
    dd if="$source" of="$target" conv=fsync status=none || return 1
    after="$(stat -c '%d:%i' "$target")"
    [ "$before" = "$after" ]
}

strip_v2_block() {
    kind="$1"
    source="$2"
    awk -v kind="$kind" '
        $0 ~ "^# BEGIN RAGEAUTH V2 .* " kind "$" {
            if (inside) exit 41
            inside = 1
            found++
            next
        }
        $0 ~ "^# END RAGEAUTH V2 .* " kind "$" {
            if (!inside) exit 42
            inside = 0
            next
        }
        !inside { print }
        END {
            if (inside || found > 1) exit 43
        }
    ' "$source"
}

render_templates() {
    base_nginx="$1"
    base_locations="$2"
    output_nginx="$3"
    output_locations="$4"
    awk -v block="$UPSTREAM_BLOCK" '
        /^map \$HTTPS_ENABLED \$https_redirect/ && !inserted {
            while ((getline line < block) > 0) print line
            close(block)
            inserted = 1
        }
        { print }
        END { if (!inserted) exit 51 }
    ' "$base_nginx" >"$output_nginx" || fail "Could not insert V2 upstreams"
    awk -v block="$LOCATION_BLOCK" '
        /^location \/ \{/ && !inserted {
            while ((getline line < block) > 0) print line
            close(block)
            inserted = 1
        }
        { print }
        END { if (!inserted) exit 52 }
    ' "$base_locations" >"$output_locations" || fail "Could not insert V2 routes"
}

combine_nginx_template() {
    template="$1"
    locations="$2"
    output="$3"
    awk -v locations="$locations" '
        /^[[:space:]]*include \/etc\/nginx\/snippets\/locations\.conf;[[:space:]]*$/ {
            while ((getline line < locations) > 0) print line
            close(locations)
            inserted++
            next
        }
        { print }
        END { if (inserted < 1) exit 62 }
    ' "$template" >"$output"
}

render_live_nginx_config() {
    template="$1"
    locations="$2"
    combined="$(mktemp /run/rageauth-v2-r6-nginx-combined.XXXXXX)"
    if ! combine_nginx_template "$template" "$locations" "$combined"; then
        rm -f "$combined"
        return 1
    fi
    work="/tmp/rageauth-v2-r6-nginx-$$"
    if ! docker exec -i -e RAGEAUTH_V2_NGINX_WORK="$work" "$NGINX_CONTAINER" sh -ec '
        work="$RAGEAUTH_V2_NGINX_WORK"
        case "$work" in /tmp/rageauth-v2-r6-nginx-[0-9]*) ;; *) exit 71 ;; esac
        cleanup() { rm -rf "$work"; }
        trap cleanup EXIT HUP INT TERM
        rm -rf "$work"
        mkdir -p "$work/templates" "$work/output"
        cat >"$work/templates/default.conf.template"
        NGINX_ENVSUBST_TEMPLATE_DIR="$work/templates" \
        NGINX_ENVSUBST_OUTPUT_DIR="$work/output" \
            /docker-entrypoint.d/20-envsubst-on-templates.sh >/dev/null
        sed "s@include /etc/nginx/conf.d/\\*.conf;@include $work/output/default.conf;@" \
            /etc/nginx/nginx.conf >"$work/nginx.conf"
        grep -Fq "include $work/output/default.conf;" "$work/nginx.conf"
        nginx -t -c "$work/nginx.conf" >/dev/null
        cat "$work/output/default.conf" >/etc/nginx/conf.d/default.conf
    ' <"$combined"; then
        rm -f "$combined"
        return 1
    fi
    rm -f "$combined"
}

wait_http_200() {
    label="$1"
    url="$2"
    host_header="${3:-}"
    attempts=0
    status=000
    while [ "$attempts" -lt 30 ]; do
        if [ -n "$host_header" ]; then
            status="$(curl --silent --show-error --max-time 5 -o /dev/null \
                -w '%{http_code}' -H "Host: $host_header" "$url" || true)"
        else
            status="$(curl --silent --show-error --max-time 5 -o /dev/null \
                -w '%{http_code}' "$url" || true)"
        fi
        [ "$status" = 200 ] && return 0
        attempts=$((attempts + 1))
        sleep 1
    done
    fail "$label did not become ready (last HTTP status: $status)"
}

rollback_on_failure() {
    status="$?"
    trap - EXIT HUP INT TERM
    if [ "$status" -ne 0 ]; then
        if [ "$MODIFIED" -eq 1 ] && [ -n "$BACKUP" ]; then
            replace_bind_mount_content "$BACKUP/nginx.conf" "$NGINX_CONF" || true
            replace_bind_mount_content "$BACKUP/locations.conf" "$LOCATIONS_CONF" || true
            render_live_nginx_config "$BACKUP/nginx.conf" "$BACKUP/locations.conf" || true
            docker exec "$NGINX_CONTAINER" nginx -t >/dev/null 2>&1 || true
            docker exec "$NGINX_CONTAINER" nginx -s reload >/dev/null 2>&1 || true
        fi
        if [ "$CONNECTED" -eq 1 ]; then
            docker network disconnect "$NETWORK" "$NGINX_CONTAINER" >/dev/null 2>&1 || true
        fi
        printf 'R6 domain-route activation failed; the previous Nginx configuration was restored.\n' >&2
    fi
    rm -f "$BASE_NGINX" "$BASE_LOCATIONS" "$NEW_NGINX" "$NEW_LOCATIONS"
    exit "$status"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk curl date dd docker grep id install mktemp rm sleep stat; do
    require_command "$command"
done
for path in \
    "$V1_ENV" "$V1_COMPOSE" "$NGINX_CONF" "$LOCATIONS_CONF" \
    "$UPSTREAM_BLOCK" "$LOCATION_BLOCK"
do
    [ -f "$path" ] && [ ! -L "$path" ] || fail "Required file is missing or unsafe: $path"
done
grep -Fq 'upstream rageauth_v2_r6_gateway {' "$UPSTREAM_BLOCK" ||
    fail "Reviewed R6 upstream is missing"
grep -Fq 'location ^~ /v2-r6-loader-gateway/ {' "$LOCATION_BLOCK" ||
    fail "Reviewed R6 route is missing"
grep -Fq 'location = /v2-r6-loader-gateway/admin {' "$LOCATION_BLOCK" ||
    fail "Reviewed R6 admin denial is missing"

NGINX_CONTAINER="$(docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q nginx)"
[ -n "$NGINX_CONTAINER" ] || fail "Domain-facing Nginx container is missing"

timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
BACKUP="$BACKUP_ROOT/nginx-$timestamp"
install -d -o root -g root -m 0700 "$BACKUP"
install -o root -g root -m 0600 "$NGINX_CONF" "$BACKUP/nginx.conf"
install -o root -g root -m 0600 "$LOCATIONS_CONF" "$BACKUP/locations.conf"

BASE_NGINX="$(mktemp /run/rageauth-v2-r6-nginx-base.XXXXXX)"
BASE_LOCATIONS="$(mktemp /run/rageauth-v2-r6-locations-base.XXXXXX)"
NEW_NGINX="$(mktemp /run/rageauth-v2-r6-nginx-next.XXXXXX)"
NEW_LOCATIONS="$(mktemp /run/rageauth-v2-r6-locations-next.XXXXXX)"
trap rollback_on_failure EXIT
trap 'exit 130' HUP INT TERM
strip_v2_block UPSTREAM "$NGINX_CONF" >"$BASE_NGINX" || fail "Existing V2 upstream markers are invalid"
strip_v2_block LOCATION "$LOCATIONS_CONF" >"$BASE_LOCATIONS" || fail "Existing V2 route markers are invalid"
render_templates "$BASE_NGINX" "$BASE_LOCATIONS" "$NEW_NGINX" "$NEW_LOCATIONS"

if ! docker inspect -f '{{json .NetworkSettings.Networks}}' "$NGINX_CONTAINER" |
    grep -q "$NETWORK"; then
    docker network connect --ip "$NETWORK_IP" "$NETWORK" "$NGINX_CONTAINER"
    CONNECTED=1
fi

MODIFIED=1
replace_bind_mount_content "$NEW_NGINX" "$NGINX_CONF" ||
    fail "Could not update the bind-mounted Nginx template"
replace_bind_mount_content "$NEW_LOCATIONS" "$LOCATIONS_CONF" ||
    fail "Could not update the bind-mounted Nginx locations"
render_live_nginx_config "$NEW_NGINX" "$NEW_LOCATIONS" ||
    fail "Could not render the live Nginx configuration"
docker exec "$NGINX_CONTAINER" nginx -t
docker exec "$NGINX_CONTAINER" nginx -s reload

wait_http_200 "R6 V2 origin route" \
    http://127.0.0.1/v2-r6-loader-gateway/health/ready api.ragebyte.xyz
wait_http_200 "R6 V2 public domain route" "$PUBLIC_BASE_URL/health/ready"
[ "$(curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}' \
    "$PUBLIC_BASE_URL/admin")" = 404 ] || fail "R6 public admin boundary is exposed"
wait_http_200 "V1 API" https://api.ragebyte.xyz/api/health
wait_http_200 "V1 primary gateway" https://api.ragebyte.xyz/loader-gateway/health
wait_http_200 "V1 COD gateway" https://api.ragebyte.xyz/cod-loader-gateway/health
wait_http_200 "Primary V2 gateway" https://api.ragebyte.xyz/v2-loader-gateway/health/ready
wait_http_200 "COD V2 gateway" https://api.ragebyte.xyz/v2-cod-loader-gateway/health/ready

MODIFIED=0
CONNECTED=0
trap - EXIT HUP INT TERM
rm -f "$BASE_NGINX" "$BASE_LOCATIONS" "$NEW_NGINX" "$NEW_LOCATIONS"
printf 'R6 V2 domain route is active: %s\n' "$PUBLIC_BASE_URL"
printf 'Rollback backup: %s\n' "$BACKUP"
