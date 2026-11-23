#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
TEST_ROOT="$(mktemp -d)"
PRODUCTION_ROOT="$TEST_ROOT/production"
V1_ROOT="$TEST_ROOT/v1"
FAKE_BIN="$TEST_ROOT/bin"
FAKE_STATE="$TEST_ROOT/state"

cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

install -d \
    "$PRODUCTION_ROOT/backups" \
    "$PRODUCTION_ROOT/config" \
    "$V1_ROOT/nginx/snippets" \
    "$FAKE_BIN" \
    "$FAKE_STATE"

cp "$ROOT/docker-compose.v2-production.yml" "$PRODUCTION_ROOT/"
cp "$ROOT/nginx-v2-production-upstream.conf" "$PRODUCTION_ROOT/"
cp "$ROOT/nginx-v2-production-location.conf" "$PRODUCTION_ROOT/"
cp "$ROOT/nginx-v2-staging-upstream.conf" "$PRODUCTION_ROOT/"
sed 's|__STAGING_ALLOWED_CIDR__|203.0.113.10/32|' \
    "$ROOT/nginx-v2-staging-location.conf" \
    >"$PRODUCTION_ROOT/nginx-v2-staging-location.conf"
cp "$ROOT/deploy-v2-production.sh" "$PRODUCTION_ROOT/"
cp "$ROOT/rollback-v2-production.sh" "$PRODUCTION_ROOT/"
printf '%s\n' \
    'V2_EDGE_NETWORK=rageauth-v2-production-edge' \
    'V2_EGRESS_NETWORK=rageauth-v2-production-egress' \
    'V2_CORE_NETWORK=rageauth-v2-production-core' \
    >"$PRODUCTION_ROOT/.env.compose"
printf 'NODE_ENV=production\n' >"$PRODUCTION_ROOT/config/gateway.env"
printf 'services: {}\n' >"$V1_ROOT/docker-compose.yaml"
printf 'DOMAIN_NAME=api.example.test\n' >"$V1_ROOT/.env"

{
    printf '%s\n' \
        'resolver 127.0.0.11 valid=10s ipv6=off;' \
        'upstream rageauth_backend {' \
        '    server authgate-backend:8000 resolve;' \
        '}'
    cat "$PRODUCTION_ROOT/nginx-v2-staging-upstream.conf"
    printf '%s\n' \
        'map $HTTPS_ENABLED $https_redirect {' \
        '    "true" 1;' \
        '    default 0;' \
        '}'
} >"$V1_ROOT/nginx/nginx.conf"
{
    printf '%s\n' \
        'location ^~ /loader-gateway/ {' \
        '    proxy_pass http://rageauth_loader_gateway/;' \
        '}' \
        'location ^~ /cod-loader-gateway/ {' \
        '    proxy_pass http://rageauth_cod_loader_gateway/;' \
        '}'
    cat "$PRODUCTION_ROOT/nginx-v2-staging-location.conf"
    printf '%s\n' \
        'location / {' \
        '    proxy_pass http://rageauth_frontend;' \
        '}'
} >"$V1_ROOT/nginx/snippets/locations.conf"
cp "$V1_ROOT/nginx/nginx.conf" "$TEST_ROOT/staging-nginx.conf"
cp "$V1_ROOT/nginx/snippets/locations.conf" \
    "$TEST_ROOT/staging-locations.conf"

printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'printf "PREFLIGHT_OK\n"' \
    >"$PRODUCTION_ROOT/preflight-v2-production.sh"
chmod +x "$PRODUCTION_ROOT/preflight-v2-production.sh"

printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'printf "%s\n" "$*" >>"$FAKE_STATE/docker-actions"' \
    'case "${1:-}" in' \
    '  compose)' \
    '    case " $* " in' \
    '      *" ps -q "*)' \
    '        eval "last=\${$#}"' \
    '        printf "fake-%s\n" "$last"' \
    '        exit 0' \
    '        ;;' \
    '      *" up -d "*) exit 0 ;;' \
    '      *" down"*) exit 0 ;;' \
    '    esac' \
    '    ;;' \
    '  inspect)' \
    '    case " $* " in' \
    '      *".Config.Image"*"rageauth-v2-production-gateway-"*) exit 1 ;;' \
    '      *".Config.Image"*"rageauth-v2-production-core-adapter-"*) exit 1 ;;' \
    '      *"NetworkSettings.Networks"*) printf "{}\n"; exit 0 ;;' \
    '      *".State.Health"*) printf "healthy\n"; exit 0 ;;' \
    '    esac' \
    '    ;;' \
    '  network)' \
    '    case "${2:-}" in' \
    '      inspect)' \
    '        case " $* " in' \
    '          *".Subnet"*"edge"*) printf "172.31.240.0/28\n" ;;' \
    '          *".Subnet"*"egress"*) printf "172.31.241.0/28\n" ;;' \
    '          *".Subnet"*"core"*) printf "172.31.242.0/28\n" ;;' \
    '          *".Internal"*"edge"*) printf "true\n" ;;' \
    '          *".Internal"*"egress"*) printf "false\n" ;;' \
    '          *".Internal"*"core"*) printf "true\n" ;;' \
    '        esac' \
    '        exit 0' \
    '        ;;' \
    '      connect|disconnect) exit 0 ;;' \
    '    esac' \
    '    ;;' \
    '  exec)' \
    '    case " $* " in' \
    '      *" nginx -t "*)' \
    '        [ "$(grep -c "^location \^~ /v2-loader-gateway/" "$V1_ROOT/nginx/snippets/locations.conf")" -le 1 ] || exit 1' \
    '        if [ "${FAKE_NGINX_FAIL_ONCE:-0}" = "1" ] &&' \
    '           [ ! -f "$FAKE_STATE/nginx-failed" ]; then' \
    '          : >"$FAKE_STATE/nginx-failed"' \
    '          exit 1' \
    '        fi' \
    '        exit 0' \
    '        ;;' \
    '      *"nginx -s reload"*) exit 0 ;;' \
    '      *"20-envsubst-on-templates.sh"*) exit 0 ;;' \
    '    esac' \
    '    ;;' \
    'esac' \
    'printf "unexpected docker call: %s\n" "$*" >&2' \
    'exit 1' \
    >"$FAKE_BIN/docker"
chmod +x "$FAKE_BIN/docker"

printf '%s\n' \
    '#!/bin/sh' \
    'printf "200"' \
    >"$FAKE_BIN/curl"
chmod +x "$FAKE_BIN/curl"

printf '%s\n' \
    '#!/bin/sh' \
    'if [ "${1:-}" = "-u" ]; then printf "0\n"; exit 0; fi' \
    'exec /usr/bin/id "$@"' \
    >"$FAKE_BIN/id"
chmod +x "$FAKE_BIN/id"

printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'target=""' \
    'for value in "$@"; do' \
    '  case "$value" in -*) ;; [0-9]*) ;; *) target="$value" ;; esac' \
    'done' \
    '[ -n "$target" ]' \
    'mkdir -p "$target"' \
    >"$FAKE_BIN/install"
chmod +x "$FAKE_BIN/install"

run_deploy() {
    PATH="$FAKE_BIN:$PATH" \
    FAKE_STATE="$FAKE_STATE" \
    PRODUCTION_ROOT="$PRODUCTION_ROOT" \
    V1_ROOT="$V1_ROOT" \
        sh "$PRODUCTION_ROOT/deploy-v2-production.sh"
}

run_rollback() {
    PATH="$FAKE_BIN:$PATH" \
    FAKE_STATE="$FAKE_STATE" \
    PRODUCTION_ROOT="$PRODUCTION_ROOT" \
    V1_ROOT="$V1_ROOT" \
        sh "$PRODUCTION_ROOT/rollback-v2-production.sh"
}

run_deploy
[ "$(grep -c '^# BEGIN RAGEAUTH V2 PRODUCTION UPSTREAM$' \
    "$V1_ROOT/nginx/nginx.conf")" -eq 1 ] ||
    fail "production upstream marker was not installed exactly once"
[ "$(grep -c '^# BEGIN RAGEAUTH V2 PRODUCTION LOCATION$' \
    "$V1_ROOT/nginx/snippets/locations.conf")" -eq 1 ] ||
    fail "production location marker was not installed exactly once"
if grep -q 'RAGEAUTH V2 STAGING' "$V1_ROOT/nginx/nginx.conf" ||
   grep -q 'RAGEAUTH V2 STAGING' \
       "$V1_ROOT/nginx/snippets/locations.conf"; then
    fail "production promotion left a staging route marker"
fi
[ "$(grep -c '^location \^~ /v2-loader-gateway/' \
    "$V1_ROOT/nginx/snippets/locations.conf")" -eq 1 ] ||
    fail "production promotion did not leave exactly one V2 location"
grep -q 'up -d --no-deps --no-build --pull never gateway-a' \
    "$FAKE_STATE/docker-actions" ||
    fail "gateway A was not updated independently"
grep -q 'up -d --no-deps --no-build --pull never gateway-b' \
    "$FAKE_STATE/docker-actions" ||
    fail "gateway B was not updated independently"
grep -q 'up -d --no-deps --no-build --pull never core-adapter-a' \
    "$FAKE_STATE/docker-actions" ||
    fail "core adapter A was not updated independently"
grep -q 'up -d --no-deps --no-build --pull never core-adapter-b' \
    "$FAKE_STATE/docker-actions" ||
    fail "core adapter B was not updated independently"
adapter_a_line="$(
    grep -n 'up -d --no-deps --no-build --pull never core-adapter-a' \
        "$FAKE_STATE/docker-actions" | head -n 1 | cut -d: -f1
)"
gateway_a_line="$(
    grep -n 'up -d --no-deps --no-build --pull never gateway-a' \
        "$FAKE_STATE/docker-actions" | head -n 1 | cut -d: -f1
)"
adapter_b_line="$(
    grep -n 'up -d --no-deps --no-build --pull never core-adapter-b' \
        "$FAKE_STATE/docker-actions" | head -n 1 | cut -d: -f1
)"
gateway_b_line="$(
    grep -n 'up -d --no-deps --no-build --pull never gateway-b' \
        "$FAKE_STATE/docker-actions" | head -n 1 | cut -d: -f1
)"
[ "$adapter_a_line" -lt "$gateway_a_line" ] ||
    fail "core adapter A was not made healthy before gateway A"
[ "$adapter_b_line" -lt "$gateway_b_line" ] ||
    fail "core adapter B was not made healthy before gateway B"
if grep -Eq 'compose .* (up|down|restart|stop).*authgate' \
    "$FAKE_STATE/docker-actions"; then
    fail "deployment issued a V1 lifecycle command"
fi

run_rollback
if grep -q 'RAGEAUTH V2 PRODUCTION' "$V1_ROOT/nginx/nginx.conf" ||
   grep -q 'RAGEAUTH V2 PRODUCTION' \
       "$V1_ROOT/nginx/snippets/locations.conf"; then
    fail "rollback left a production route marker"
fi
grep -q '^location \^~ /loader-gateway/' \
    "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "rollback removed the V1 Ragebyte route"
grep -q '^location \^~ /cod-loader-gateway/' \
    "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "rollback removed the V1 COD route"

cp "$TEST_ROOT/staging-nginx.conf" "$V1_ROOT/nginx/nginx.conf"
cp "$TEST_ROOT/staging-locations.conf" \
    "$V1_ROOT/nginx/snippets/locations.conf"
cp "$V1_ROOT/nginx/nginx.conf" "$TEST_ROOT/before-failure-nginx.conf"
cp "$V1_ROOT/nginx/snippets/locations.conf" \
    "$TEST_ROOT/before-failure-locations.conf"
rm -f "$FAKE_STATE/nginx-failed"
FAKE_NGINX_FAIL_ONCE=1 \
PATH="$FAKE_BIN:$PATH" \
FAKE_STATE="$FAKE_STATE" \
PRODUCTION_ROOT="$PRODUCTION_ROOT" \
V1_ROOT="$V1_ROOT" \
    sh "$PRODUCTION_ROOT/deploy-v2-production.sh" &&
    fail "simulated Nginx validation failure unexpectedly succeeded"
cmp -s "$TEST_ROOT/before-failure-nginx.conf" \
    "$V1_ROOT/nginx/nginx.conf" ||
    fail "failed deployment did not restore nginx.conf"
cmp -s "$TEST_ROOT/before-failure-locations.conf" \
    "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "failed deployment did not restore locations.conf"

printf '%s\n' \
    '# BEGIN RAGEAUTH V2 STAGING LOCATION' \
    'location ^~ /v2-loader-gateway/ {' \
    '    deny all;' \
    '}' \
    >>"$V1_ROOT/nginx/snippets/locations.conf"
cp "$V1_ROOT/nginx/nginx.conf" "$TEST_ROOT/before-malformed-nginx.conf"
cp "$V1_ROOT/nginx/snippets/locations.conf" \
    "$TEST_ROOT/before-malformed-locations.conf"
run_deploy &&
    fail "unterminated staging route marker unexpectedly passed"
cmp -s "$TEST_ROOT/before-malformed-nginx.conf" \
    "$V1_ROOT/nginx/nginx.conf" ||
    fail "malformed-marker failure changed nginx.conf"
cmp -s "$TEST_ROOT/before-malformed-locations.conf" \
    "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "malformed-marker failure changed locations.conf"

printf 'PASS: production rolling deploy, V1 preservation, rollback, failure restoration\n'
