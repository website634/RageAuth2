#!/bin/sh
set -eu

STAGING_ROOT="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
ALLOWED_CIDR="${1:-${V2_STAGING_ALLOWED_CIDR:-}}"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
UPSTREAM_BLOCK="$STAGING_ROOT/nginx-v2-staging-upstream.conf"
LOCATION_TEMPLATE="$STAGING_ROOT/nginx-v2-staging-location.conf"
BACKUP_ROOT="$STAGING_ROOT/backups"
UPSTREAM_BEGIN="# BEGIN RAGEAUTH V2 STAGING UPSTREAM"
UPSTREAM_END="# END RAGEAUTH V2 STAGING UPSTREAM"
LOCATION_BEGIN="# BEGIN RAGEAUTH V2 STAGING LOCATION"
LOCATION_END="# END RAGEAUTH V2 STAGING LOCATION"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -n "$ALLOWED_CIDR" ] || fail "Pass the tester IPv4 CIDR, for example 203.0.113.10/32"
[ -f "$NGINX_CONF" ] || fail "Missing $NGINX_CONF"
[ -f "$LOCATIONS_CONF" ] || fail "Missing $LOCATIONS_CONF"
[ -f "$UPSTREAM_BLOCK" ] || fail "Missing $UPSTREAM_BLOCK"
[ -f "$LOCATION_TEMPLATE" ] || fail "Missing $LOCATION_TEMPLATE"
docker inspect rageauth-v2-staging-gateway >/dev/null 2>&1 ||
    fail "The V2 staging gateway container is not running"

normalized_cidr="$(
    python3 - "$ALLOWED_CIDR" <<'PY'
import ipaddress
import sys
network = ipaddress.ip_network(sys.argv[1], strict=False)
if network.version != 4:
    raise SystemExit("Only an IPv4 staging allowlist is supported")
print(network.with_prefixlen)
PY
)" || fail "Invalid staging IPv4 CIDR: $ALLOWED_CIDR"

v1_env="$V1_ROOT/.env"
nginx_container="$(
    docker compose \
        --env-file "$v1_env" \
        -f "$V1_ROOT/docker-compose.yaml" \
        ps -q nginx
)"
[ -n "$nginx_container" ] || fail "The V1 Nginx container is not running"

render_active_nginx_config() {
    docker exec \
        "$nginx_container" \
        /docker-entrypoint.d/20-envsubst-on-templates.sh
}

timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
backup_dir="$BACKUP_ROOT/nginx-$timestamp"
umask 077
install -d -m 0700 "$backup_dir"
cp -p "$NGINX_CONF" "$backup_dir/nginx.conf"
cp -p "$LOCATIONS_CONF" "$backup_dir/locations.conf"
printf '%s\n' "$backup_dir" >"$STAGING_ROOT/.last-nginx-backup"

rendered_location="$(mktemp)"
base_nginx="$(mktemp)"
base_locations="$(mktemp)"
new_nginx="$(mktemp)"
new_locations="$(mktemp)"
rollback_needed=0

cleanup() {
    rm -f \
        "$rendered_location" \
        "$base_nginx" \
        "$base_locations" \
        "$new_nginx" \
        "$new_locations"
}

restore_on_failure() {
    status="$?"
    trap - EXIT HUP INT TERM
    if [ "$rollback_needed" -eq 1 ]; then
        cp -p "$backup_dir/nginx.conf" "$NGINX_CONF"
        cp -p "$backup_dir/locations.conf" "$LOCATIONS_CONF"
        render_active_nginx_config >/dev/null 2>&1 || true
        docker exec "$nginx_container" nginx -t >/dev/null 2>&1 || true
        docker exec "$nginx_container" nginx -s reload >/dev/null 2>&1 || true
    fi
    cleanup
    exit "$status"
}
trap restore_on_failure EXIT HUP INT TERM

strip_block() {
    file="$1"
    begin="$2"
    end="$3"
    awk -v begin="$begin" -v end="$end" '
        $0 == begin { removing = 1; next }
        $0 == end { removing = 0; next }
        !removing { print }
    ' "$file"
}

sed "s|__STAGING_ALLOWED_CIDR__|$normalized_cidr|g" \
    "$LOCATION_TEMPLATE" >"$rendered_location"
strip_block \
    "$NGINX_CONF" \
    "$UPSTREAM_BEGIN" \
    "$UPSTREAM_END" >"$base_nginx"
strip_block \
    "$LOCATIONS_CONF" \
    "$LOCATION_BEGIN" \
    "$LOCATION_END" >"$base_locations"

awk -v block="$UPSTREAM_BLOCK" '
    !inserted && /^map \$HTTPS_ENABLED / {
        while ((getline line < block) > 0) print line
        close(block)
        print ""
        inserted = 1
    }
    { print }
    END {
        if (!inserted) exit 42
    }
' "$base_nginx" >"$new_nginx" ||
    fail "Could not find the Nginx upstream insertion point"

awk -v block="$rendered_location" '
    !inserted && /^location \/ \{$/ {
        while ((getline line < block) > 0) print line
        close(block)
        print ""
        inserted = 1
    }
    { print }
    END {
        if (!inserted) exit 42
    }
' "$base_locations" >"$new_locations" ||
    fail "Could not find the Nginx location insertion point"

cat "$new_nginx" >"$NGINX_CONF"
cat "$new_locations" >"$LOCATIONS_CONF"
rollback_needed=1

render_active_nginx_config
docker exec "$nginx_container" nginx -t
docker exec "$nginx_container" nginx -s reload
rollback_needed=0

cleanup
trap - EXIT HUP INT TERM
printf 'Restricted V2 route installed for %s.\n' "$normalized_cidr"
printf 'Backup: %s\n' "$backup_dir"
