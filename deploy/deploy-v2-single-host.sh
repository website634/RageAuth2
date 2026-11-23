#!/bin/sh
set -eu

ROOT="${SINGLE_HOST_ROOT:-/opt/rageauth-v2-single-host}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
STAGING_ROOT="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
COMPOSE_FILE="$ROOT/docker-compose.v2-single-host.yml"
COMPOSE_ENV="$ROOT/.env.compose"
PREFLIGHT="$ROOT/preflight-v2-single-host.sh"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
V1_ENV="$V1_ROOT/.env"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
UPSTREAM_BLOCK="$ROOT/nginx-v2-single-host-upstream.conf"
LOCATION_BLOCK="$ROOT/nginx-v2-single-host-location.conf"
BACKUP_ROOT="$ROOT/backups"
PUBLIC_SDK_CONFIG="$ROOT/public-sdk-config.env"
CLOUDFLARE_V2_URL="${V2_CLOUDFLARE_READY_URL:-https://api.ragebyte.xyz/v2-loader-gateway/health/ready}"

SH_UPSTREAM_BEGIN='# BEGIN RAGEAUTH V2 SINGLE HOST UPSTREAM'
SH_UPSTREAM_END='# END RAGEAUTH V2 SINGLE HOST UPSTREAM'
SH_LOCATION_BEGIN='# BEGIN RAGEAUTH V2 SINGLE HOST LOCATION'
SH_LOCATION_END='# END RAGEAUTH V2 SINGLE HOST LOCATION'
PROD_UPSTREAM_BEGIN='# BEGIN RAGEAUTH V2 PRODUCTION UPSTREAM'
PROD_UPSTREAM_END='# END RAGEAUTH V2 PRODUCTION UPSTREAM'
PROD_LOCATION_BEGIN='# BEGIN RAGEAUTH V2 PRODUCTION LOCATION'
PROD_LOCATION_END='# END RAGEAUTH V2 PRODUCTION LOCATION'
STAGING_UPSTREAM_BEGIN='# BEGIN RAGEAUTH V2 STAGING UPSTREAM'
STAGING_UPSTREAM_END='# END RAGEAUTH V2 STAGING UPSTREAM'
STAGING_LOCATION_BEGIN='# BEGIN RAGEAUTH V2 STAGING LOCATION'
STAGING_LOCATION_END='# END RAGEAUTH V2 STAGING LOCATION'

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

check_v2_edge_200() {
    label="$1"
    url="$2"
    code="$(
        curl --silent --show-error --output /dev/null \
            --write-out '%{http_code}' --connect-timeout 5 --max-time 20 \
            --cacert "$PUBLIC_V2_CA" "$url"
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

assert_v1_unchanged() {
    snapshot_v1 "$v1_after"
    cmp -s "$v1_before" "$v1_after" ||
        fail "A V1 container changed identity during V2 deployment"
    [ "$(sha256sum "$V1_COMPOSE" | awk '{print $1}')" = "$v1_compose_hash" ] ||
        fail "V1 Compose configuration changed during V2 deployment"
    [ "$(sha256sum "$V1_ENV" | awk '{print $1}')" = "$v1_env_hash" ] ||
        fail "V1 environment changed during V2 deployment"
}

ensure_network() {
    name="$1"
    subnet="$2"
    internal="$3"
    marker="$4"
    masquerade="${5:-default}"
    if docker network inspect "$name" >/dev/null 2>&1; then
        actual_subnet="$(
            docker network inspect --format \
                '{{range .IPAM.Config}}{{if .Subnet}}{{.Subnet}}{{end}}{{end}}' "$name"
        )"
        actual_internal="$(docker network inspect --format '{{.Internal}}' "$name")"
        actual_driver="$(docker network inspect --format '{{.Driver}}' "$name")"
        [ "$actual_subnet" = "$subnet" ] ||
            fail "Existing network $name uses unexpected subnet $actual_subnet"
        [ "$actual_internal" = "$internal" ] ||
            fail "Existing network $name has unexpected internal=$actual_internal"
        [ "$actual_driver" = bridge ] ||
            fail "Existing network $name uses unexpected driver $actual_driver"
        if [ "$masquerade" != default ]; then
            actual_masquerade="$(
                docker network inspect --format \
                    '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}' \
                    "$name"
            )"
            [ "$actual_masquerade" = "$masquerade" ] ||
                fail "Existing network $name has unexpected IP masquerading=$actual_masquerade"
        fi
        return
    fi
    set -- docker network create --driver bridge --subnet "$subnet"
    [ "$internal" != true ] || set -- "$@" --internal
    [ "$masquerade" = default ] ||
        set -- "$@" --opt "com.docker.network.bridge.enable_ip_masquerade=$masquerade"
    "$@" "$name" >/dev/null
    eval "$marker=1"
}

assert_public_edge_binding() {
    binding="$(
        docker inspect --format \
            '{{range (index .NetworkSettings.Ports "8443/tcp")}}{{printf "%s:%s" .HostIp .HostPort}}{{end}}' \
            rageauth-v2-single-host-edge
    )"
    [ "$binding" = 0.0.0.0:8443 ] ||
        fail "The V2 edge did not publish the required 0.0.0.0:8443 binding"
}

wait_healthy() {
    container="$1"
    remaining=150
    while [ "$remaining" -gt 0 ]; do
        state="$(
            docker inspect --format \
                '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
                "$container" 2>/dev/null || true
        )"
        [ "$state" = healthy ] && return
        [ "$state" = unhealthy ] && {
            docker logs --tail 80 "$container" >&2 || true
            fail "$container became unhealthy"
        }
        sleep 2
        remaining=$((remaining - 2))
    done
    docker logs --tail 80 "$container" >&2 || true
    fail "$container did not become healthy within 150 seconds"
}

strip_v2_blocks() {
    file="$1"
    single_begin="$2"
    single_end="$3"
    production_begin="$4"
    production_end="$5"
    staging_begin="$6"
    staging_end="$7"
    awk \
        -v single_begin="$single_begin" -v single_end="$single_end" \
        -v production_begin="$production_begin" -v production_end="$production_end" \
        -v staging_begin="$staging_begin" -v staging_end="$staging_end" '
        $0 == single_begin {
            if (removing != "" || ++single_count > 1) exit 42
            removing = "single"; next
        }
        $0 == single_end {
            if (removing != "single") exit 42
            removing = ""; next
        }
        $0 == production_begin {
            if (removing != "" || ++production_count > 1) exit 42
            removing = "production"; next
        }
        $0 == production_end {
            if (removing != "production") exit 42
            removing = ""; next
        }
        $0 == staging_begin {
            if (removing != "" || ++staging_count > 1) exit 42
            removing = "staging"; next
        }
        $0 == staging_end {
            if (removing != "staging") exit 42
            removing = ""; next
        }
        !removing { print }
        END { if (removing != "") exit 42 }
    ' "$file"
}

render_nginx() {
    docker exec "$nginx_container" \
        /docker-entrypoint.d/20-envsubst-on-templates.sh
}

staging_is_running() {
    [ -f "$STAGING_ROOT/docker-compose.v2-staging.yml" ] || return 1
    [ -f "$STAGING_ROOT/.env.compose" ] || return 1
    staging_gateway="$(
        docker compose --env-file "$STAGING_ROOT/.env.compose" \
            -f "$STAGING_ROOT/docker-compose.v2-staging.yml" ps -q gateway 2>/dev/null || true
    )"
    [ -n "$staging_gateway" ] || return 1
    [ "$(docker inspect --format '{{.State.Running}}' "$staging_gateway" 2>/dev/null || true)" = true ]
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -x "$PREFLIGHT" ] || fail "Single-host preflight is missing"
for file in "$NGINX_CONF" "$LOCATIONS_CONF" "$UPSTREAM_BLOCK" "$LOCATION_BLOCK" "$PUBLIC_SDK_CONFIG"; do
    [ -f "$file" ] || fail "Required Nginx file is missing: $file"
done

"$PREFLIGHT"
PUBLIC_V2_BASE="$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_BASE_URL)"
PUBLIC_V2_CA="$(read_env_value "$PUBLIC_SDK_CONFIG" RAGEAUTH_V2_TLS_CA_CERT_FILE)"
[ -n "$PUBLIC_V2_BASE" ] && [ -f "$PUBLIC_V2_CA" ] ||
    fail "Public V2 edge trust configuration is incomplete"
PUBLIC_V2_URL="${V2_PUBLIC_READY_URL:-$PUBLIC_V2_BASE/health/ready}"
EDGE_NETWORK="$(read_env_value "$COMPOSE_ENV" V2_EDGE_NETWORK)"
CORE_NETWORK="$(read_env_value "$COMPOSE_ENV" V2_CORE_NETWORK)"
TRUST_NETWORK="$(read_env_value "$COMPOSE_ENV" V2_TRUST_NETWORK)"
STATE_NETWORK="$(read_env_value "$COMPOSE_ENV" V2_STATE_NETWORK)"
EGRESS_NETWORK="$(read_env_value "$COMPOSE_ENV" V2_EGRESS_NETWORK)"
V1_CORE_NETWORK="$(read_env_value "$COMPOSE_ENV" V1_CORE_NETWORK)"
for network in "$EDGE_NETWORK" "$CORE_NETWORK" "$TRUST_NETWORK" "$STATE_NETWORK" "$EGRESS_NETWORK"; do
    [ -n "$network" ] || fail "A V2 network name is empty"
done
[ -n "$V1_CORE_NETWORK" ] || fail "The V1 core network name is empty"
docker network inspect "$V1_CORE_NETWORK" >/dev/null 2>&1 ||
    fail "The V1 core network is unavailable"

check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health

v1_before="$(mktemp)"
v1_after="$(mktemp)"
base_nginx="$(mktemp)"
base_locations="$(mktemp)"
new_nginx="$(mktemp)"
new_locations="$(mktemp)"
snapshot_v1 "$v1_before"
nginx_container="$(sed -n 's/^nginx=//p' "$v1_before")"
[ -n "$nginx_container" ] || fail "Could not identify the V1 Nginx container"
v1_compose_hash="$(sha256sum "$V1_COMPOSE" | awk '{print $1}')"
v1_env_hash="$(sha256sum "$V1_ENV" | awk '{print $1}')"

timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
backup_dir="$BACKUP_ROOT/nginx-$timestamp"
[ ! -e "$backup_dir" ] || fail "Backup directory already exists: $backup_dir"
install -d -m 0700 "$backup_dir"
cp -p "$NGINX_CONF" "$backup_dir/nginx.conf"
cp -p "$LOCATIONS_CONF" "$backup_dir/locations.conf"
cp -p "$COMPOSE_ENV" "$backup_dir/compose.env"

strip_v2_blocks "$NGINX_CONF" \
    "$SH_UPSTREAM_BEGIN" "$SH_UPSTREAM_END" \
    "$PROD_UPSTREAM_BEGIN" "$PROD_UPSTREAM_END" \
    "$STAGING_UPSTREAM_BEGIN" "$STAGING_UPSTREAM_END" \
    >"$base_nginx" || fail "Existing V2 upstream markers are malformed or duplicated"
strip_v2_blocks "$LOCATIONS_CONF" \
    "$SH_LOCATION_BEGIN" "$SH_LOCATION_END" \
    "$PROD_LOCATION_BEGIN" "$PROD_LOCATION_END" \
    "$STAGING_LOCATION_BEGIN" "$STAGING_LOCATION_END" \
    >"$base_locations" || fail "Existing V2 location markers are malformed or duplicated"

awk -v block="$UPSTREAM_BLOCK" '
    !inserted && /^map \$HTTPS_ENABLED / {
        while ((getline line < block) > 0) print line
        close(block)
        print ""
        inserted = 1
    }
    { print }
    END { if (!inserted) exit 42 }
' "$base_nginx" >"$new_nginx" || fail "Nginx upstream insertion point was not found"
awk -v block="$LOCATION_BLOCK" '
    !inserted && /^location \/ \{$/ {
        while ((getline line < block) > 0) print line
        close(block)
        print ""
        inserted = 1
    }
    { print }
    END { if (!inserted) exit 42 }
' "$base_locations" >"$new_locations" || fail "Nginx location insertion point was not found"
[ "$(grep -c '^location \^~ /v2-loader-gateway/' "$new_locations")" -eq 1 ] ||
    fail "Rendered Nginx configuration does not contain exactly one V2 route"

prior_image="$(docker inspect --format '{{.Config.Image}}' rageauth-v2-single-host-gateway-a 2>/dev/null || true)"
prior_deployment=0
[ -z "$prior_image" ] || prior_deployment=1
printf '%s\n' "$prior_image" >"$backup_dir/prior-image"
staging_was_running=0
staging_is_running && staging_was_running=1
route_changed=0
nginx_connected=0
staging_stopped=0
edge_created=0
core_created=0
trust_created=0
state_created=0
egress_created=0

cleanup() {
    rm -f "$v1_before" "$v1_after" "$base_nginx" "$base_locations" "$new_nginx" "$new_locations"
}

rollback_failure() {
    status="$?"
    trap - EXIT HUP INT TERM
    if [ "$route_changed" -eq 1 ]; then
        cp -p "$backup_dir/nginx.conf" "$NGINX_CONF"
        cp -p "$backup_dir/locations.conf" "$LOCATIONS_CONF"
        render_nginx >/dev/null 2>&1 || true
        docker exec "$nginx_container" nginx -t >/dev/null 2>&1 || true
        docker exec "$nginx_container" nginx -s reload >/dev/null 2>&1 || true
    fi
    if [ "$prior_deployment" -eq 1 ]; then
        V2_GATEWAY_IMAGE="$prior_image" docker compose \
            --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
            up -d --no-build --pull never >/dev/null 2>&1 || true
    else
        docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" down \
            >/dev/null 2>&1 || true
    fi
    if [ "$staging_stopped" -eq 1 ] && [ "$staging_was_running" -eq 1 ]; then
        docker compose --env-file "$STAGING_ROOT/.env.compose" \
            -f "$STAGING_ROOT/docker-compose.v2-staging.yml" start \
            >/dev/null 2>&1 || true
    fi
    if [ "$nginx_connected" -eq 1 ]; then
        docker network disconnect "$EDGE_NETWORK" "$nginx_container" >/dev/null 2>&1 || true
    fi
    [ "$edge_created" -eq 0 ] || docker network rm "$EDGE_NETWORK" >/dev/null 2>&1 || true
    [ "$core_created" -eq 0 ] || docker network rm "$CORE_NETWORK" >/dev/null 2>&1 || true
    [ "$trust_created" -eq 0 ] || docker network rm "$TRUST_NETWORK" >/dev/null 2>&1 || true
    [ "$state_created" -eq 0 ] || docker network rm "$STATE_NETWORK" >/dev/null 2>&1 || true
    [ "$egress_created" -eq 0 ] || docker network rm "$EGRESS_NETWORK" >/dev/null 2>&1 || true
    cleanup
    exit "$status"
}
trap rollback_failure EXIT HUP INT TERM

ensure_network "$EDGE_NETWORK" 172.31.244.0/28 false edge_created false
ensure_network "$CORE_NETWORK" 172.31.245.0/28 true core_created
ensure_network "$TRUST_NETWORK" 172.31.246.0/28 true trust_created
ensure_network "$STATE_NETWORK" 172.31.247.0/28 true state_created
ensure_network "$EGRESS_NETWORK" 172.31.248.0/28 true egress_created

docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
    up -d --no-deps --no-build --pull never redis-v2
wait_healthy rageauth-v2-single-host-redis
for service in signer-v2 audit-v2 v1-core-bridge core-adapter-a core-adapter-b gateway-a gateway-b edge-v2; do
    docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
        up -d --no-deps --no-build --pull never "$service"
    case "$service" in
        signer-v2) container=rageauth-v2-single-host-signer ;;
        audit-v2) container=rageauth-v2-single-host-audit ;;
        v1-core-bridge) container=rageauth-v2-single-host-v1-core-bridge ;;
        core-adapter-a) container=rageauth-v2-single-host-core-adapter-a ;;
        core-adapter-b) container=rageauth-v2-single-host-core-adapter-b ;;
        gateway-a) container=rageauth-v2-single-host-gateway-a ;;
        gateway-b) container=rageauth-v2-single-host-gateway-b ;;
        edge-v2) container=rageauth-v2-single-host-edge ;;
    esac
    wait_healthy "$container"
done

assert_public_edge_binding
check_v2_edge_200 v2_direct_ready "$PUBLIC_V2_URL"

if docker inspect --format '{{json .NetworkSettings.Networks}}' "$nginx_container" |
    grep -Fq "\"$EDGE_NETWORK\""
then
    nginx_edge_ip="$(
        docker inspect --format \
            "{{with index .NetworkSettings.Networks \"$EDGE_NETWORK\"}}{{.IPAddress}}{{end}}" \
            "$nginx_container"
    )"
    [ "$nginx_edge_ip" = 172.31.244.2 ] ||
        fail "Nginx already uses unexpected V2 edge IP $nginx_edge_ip"
else
    docker network connect --ip 172.31.244.2 "$EDGE_NETWORK" "$nginx_container"
    nginx_connected=1
fi

cat "$new_nginx" >"$NGINX_CONF"
cat "$new_locations" >"$LOCATIONS_CONF"
route_changed=1
render_nginx
docker exec "$nginx_container" nginx -t
docker exec "$nginx_container" nginx -s reload

check_http_200 v2_cloudflare_ready "$CLOUDFLARE_V2_URL"
check_v2_edge_200 v2_direct_ready "$PUBLIC_V2_URL"
check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health
assert_v1_unchanged

if [ "$staging_was_running" -eq 1 ]; then
    staging_stopped=1
    docker compose --env-file "$STAGING_ROOT/.env.compose" \
        -f "$STAGING_ROOT/docker-compose.v2-staging.yml" stop
fi
check_http_200 v2_cloudflare_ready "$CLOUDFLARE_V2_URL"
check_v2_edge_200 v2_direct_ready "$PUBLIC_V2_URL"
check_http_200 v1_core https://api.ragebyte.xyz/api/health
check_http_200 v1_ragebyte https://api.ragebyte.xyz/loader-gateway/health
check_http_200 v1_cod https://api.ragebyte.xyz/cod-loader-gateway/health
assert_v1_unchanged

printf '%s\n' "$backup_dir" >"$ROOT/.last-single-host-backup"
printf '%s\n' "$staging_was_running" >"$backup_dir/staging-was-running"
route_changed=0
cleanup
trap - EXIT HUP INT TERM
printf 'RageAuth V2 single-host production deployed beside V1.\n'
printf 'All V1 container identities and V1 health endpoints are unchanged.\n'
printf 'Rollback snapshot: %s\n' "$backup_dir"
