#!/bin/sh
set -eu

STAGING_ROOT="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
PUBLIC_URL="${V2_PUBLIC_BASE_URL:-https://api.ragebyte.xyz/v2-loader-gateway}"
COMPOSE_FILE="$STAGING_ROOT/docker-compose.v2-staging.yml"
COMPOSE_ENV="$STAGING_ROOT/.env.compose"
V1_ENV="$V1_ROOT/.env"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

check_http() {
    label="$1"
    url="$2"
    expected="$3"
    code="$(
        curl \
            --silent \
            --show-error \
            --output /tmp/rageauth-v2-validation-body \
            --write-out '%{http_code}' \
            --connect-timeout 5 \
            --max-time 15 \
            "$url"
    )"
    [ "$code" = "$expected" ] ||
        fail "$label returned HTTP $code instead of $expected"
    printf '%s|HTTP %s\n' "$label" "$code"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -f "$COMPOSE_ENV" ] || fail "Missing $COMPOSE_ENV"

printf '[v2_containers]\n'
docker compose \
    --env-file "$COMPOSE_ENV" \
    -f "$COMPOSE_FILE" \
    ps

gateway_health="$(
    docker inspect \
        --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        rageauth-v2-staging-gateway
)"
[ "$gateway_health" = "healthy" ] ||
    fail "V2 gateway state is $gateway_health"

redis_health="$(
    docker inspect \
        --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        rageauth-v2-staging-redis
)"
[ "$redis_health" = "healthy" ] ||
    fail "V2 Redis state is $redis_health"

printf '\n[v2_internal_health]\n'
docker exec rageauth-v2-staging-gateway node -e \
    "fetch('http://127.0.0.1:3000/health/live').then(async r => { console.log('live|HTTP ' + r.status); if (!r.ok) process.exit(1); }).catch(e => { console.error(e); process.exit(1); })"
docker exec rageauth-v2-staging-gateway node -e \
    "fetch('http://127.0.0.1:3000/health/ready').then(async r => { console.log('ready|HTTP ' + r.status); if (!r.ok) { console.error(await r.text()); process.exit(1); } }).catch(e => { console.error(e); process.exit(1); })"

printf '\n[v1_containers]\n'
for service in \
    authgate-backend \
    authgate-frontend \
    secure-loader-gateway \
    cod-secure-loader-gateway \
    nginx
do
    container="$(
        docker compose \
            --env-file "$V1_ENV" \
            -f "$V1_COMPOSE" \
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
    printf '%s|%s\n' "$service" "$state"
done

printf '\n[public_regression]\n'
check_http api_health https://api.ragebyte.xyz/api/health 200
check_http ragebyte_v1_health https://api.ragebyte.xyz/loader-gateway/health 200
check_http cod_v1_health https://api.ragebyte.xyz/cod-loader-gateway/health 200
check_http rageauth_v2_live "$PUBLIC_URL/health/live" 200
check_http rageauth_v2_ready "$PUBLIC_URL/health/ready" 200

rm -f /tmp/rageauth-v2-validation-body
printf '\nAll V1 regression and V2 staging health checks passed.\n'
