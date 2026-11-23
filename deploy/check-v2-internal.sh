#!/bin/sh
set -eu

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

gateway_state="$(
    docker inspect \
        --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        rageauth-v2-staging-gateway
)"
redis_state="$(
    docker inspect \
        --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        rageauth-v2-staging-redis
)"
[ "$gateway_state" = "healthy" ] || fail "V2 gateway is $gateway_state"
[ "$redis_state" = "healthy" ] || fail "V2 Redis is $redis_state"

printf '[v2_containers]\n'
docker ps \
    --filter name=rageauth-v2-staging \
    --format '{{.Names}}|{{.Status}}|{{.Ports}}'
[ -z "$(docker port rageauth-v2-staging-gateway 2>/dev/null)" ] ||
    fail "V2 gateway unexpectedly publishes a host port"
[ -z "$(docker port rageauth-v2-staging-redis 2>/dev/null)" ] ||
    fail "V2 Redis unexpectedly publishes a host port"

printf '\n[v2_internal_health]\n'
docker exec rageauth-v2-staging-gateway node -e '
fetch("http://127.0.0.1:3000/health/live")
  .then(async (response) => {
    console.log(`live|HTTP ${response.status}|${await response.text()}`);
    if (!response.ok) process.exit(1);
  })
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
'
docker exec rageauth-v2-staging-gateway node -e '
fetch("http://127.0.0.1:3000/health/ready")
  .then(async (response) => {
    console.log(`ready|HTTP ${response.status}|${await response.text()}`);
    if (!response.ok) process.exit(1);
  })
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
'

printf '\n[v1_public_regression]\n'
for item in \
    "api|https://api.ragebyte.xyz/api/health" \
    "ragebyte|https://api.ragebyte.xyz/loader-gateway/health" \
    "cod|https://api.ragebyte.xyz/cod-loader-gateway/health"
do
    label="${item%%|*}"
    url="${item#*|}"
    code="$(
        curl \
            --silent \
            --show-error \
            --output /dev/null \
            --write-out '%{http_code}' \
            --connect-timeout 5 \
            --max-time 15 \
            "$url"
    )"
    [ "$code" = "200" ] || fail "$label V1 health returned HTTP $code"
    printf '%s|HTTP %s\n' "$label" "$code"
done

printf '\nInternal V2 and public V1 checks passed.\n'
