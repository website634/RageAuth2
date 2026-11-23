#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
TEST_ROOT="$(mktemp -d)"
STAGING_ROOT="$TEST_ROOT/staging"
V1_ROOT="$TEST_ROOT/v1"
FAKE_BIN="$TEST_ROOT/bin"
FAKE_STATE="$TEST_ROOT/fake-state"

cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

install -d \
    "$STAGING_ROOT" \
    "$STAGING_ROOT/backups" \
    "$STAGING_ROOT/secrets" \
    "$V1_ROOT/nginx/snippets" \
    "$FAKE_BIN" \
    "$FAKE_STATE"

cp "$ROOT/nginx-v2-staging-upstream.conf" "$STAGING_ROOT/"
cp "$ROOT/nginx-v2-staging-location.conf" "$STAGING_ROOT/"
cp "$ROOT/docker-compose.v2-staging.yml" "$STAGING_ROOT/"
printf 'V1_DOCKER_NETWORK=fake\nV2_REDIS_PASSWORD=fake\n' \
    >"$STAGING_ROOT/.env.compose"
printf 'DOMAIN_NAME=api.example.test\n' >"$V1_ROOT/.env"
printf 'services: {}\n' >"$V1_ROOT/docker-compose.yaml"

printf '%s\n' \
    'resolver 127.0.0.11 valid=10s ipv6=off;' \
    'upstream rageauth_backend {' \
    '    server authgate-backend:8000 resolve;' \
    '}' \
    'map $HTTPS_ENABLED $https_redirect {' \
    '    "true" 1;' \
    '    default 0;' \
    '}' \
    >"$V1_ROOT/nginx/nginx.conf"

printf '%s\n' \
    'location ^~ /loader-gateway/ {' \
    '    proxy_pass http://rageauth_loader_gateway/;' \
    '}' \
    'location ^~ /cod-loader-gateway/ {' \
    '    proxy_pass http://rageauth_cod_loader_gateway/;' \
    '}' \
    'location / {' \
    '    proxy_pass http://rageauth_frontend;' \
    '}' \
    >"$V1_ROOT/nginx/snippets/locations.conf"

printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'if [ "${1:-}" = "inspect" ]; then exit 0; fi' \
    'if [ "${1:-}" = "compose" ]; then' \
    '    case " $* " in' \
    '        *" ps -q nginx "*) printf "fake-nginx\n"; exit 0 ;;' \
    '        *" down "*) printf "down\n" >>"$FAKE_STATE/actions"; exit 0 ;;' \
    '    esac' \
    'fi' \
    'if [ "${1:-}" = "exec" ]; then' \
    '    case " $* " in' \
    '        *" /docker-entrypoint.d/20-envsubst-on-templates.sh "*)' \
    '            printf "render\n" >>"$FAKE_STATE/actions"' \
    '            exit 0' \
    '            ;;' \
    '        *" nginx -t "*)' \
    '            if [ "${FAKE_NGINX_FAIL_ONCE:-0}" = "1" ] &&' \
    '               [ ! -f "$FAKE_STATE/failed-once" ]; then' \
    '                : >"$FAKE_STATE/failed-once"' \
    '                exit 1' \
    '            fi' \
    '            printf "test\n" >>"$FAKE_STATE/actions"' \
    '            exit 0' \
    '            ;;' \
    '        *" nginx -s reload "*)' \
    '            printf "reload\n" >>"$FAKE_STATE/actions"' \
    '            exit 0' \
    '            ;;' \
    '    esac' \
    'fi' \
    'printf "unexpected docker call: %s\n" "$*" >&2' \
    'exit 1' \
    >"$FAKE_BIN/docker"
chmod +x "$FAKE_BIN/docker"

printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'printf "%s\n" "$2"' \
    >"$FAKE_BIN/python3"
chmod +x "$FAKE_BIN/python3"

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
    '    case "$value" in -*) ;; [0-9]*) ;; *) target="$value" ;; esac' \
    'done' \
    '[ -n "$target" ]' \
    'mkdir -p "$target"' \
    >"$FAKE_BIN/install"
chmod +x "$FAKE_BIN/install"

run_install() {
    cidr="$1"
    PATH="$FAKE_BIN:$PATH" \
    FAKE_STATE="$FAKE_STATE" \
    STAGING_ROOT="$STAGING_ROOT" \
    V1_ROOT="$V1_ROOT" \
        sh "$ROOT/install-v2-staging-route.sh" "$cidr"
}

run_rollback() {
    PATH="$FAKE_BIN:$PATH" \
    FAKE_STATE="$FAKE_STATE" \
    STAGING_ROOT="$STAGING_ROOT" \
    V1_ROOT="$V1_ROOT" \
        sh "$ROOT/rollback-v2-staging.sh"
}

run_install 203.0.113.10/32
[ "$(grep -c '^# BEGIN RAGEAUTH V2 STAGING UPSTREAM$' "$V1_ROOT/nginx/nginx.conf")" -eq 1 ] ||
    fail "upstream marker was not installed exactly once"
[ "$(grep -c '^# BEGIN RAGEAUTH V2 STAGING LOCATION$' "$V1_ROOT/nginx/snippets/locations.conf")" -eq 1 ] ||
    fail "location marker was not installed exactly once"
grep -q 'allow 203.0.113.10/32;' "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "initial allowlist was not rendered"

run_install 203.0.113.11/32
[ "$(grep -c '^# BEGIN RAGEAUTH V2 STAGING UPSTREAM$' "$V1_ROOT/nginx/nginx.conf")" -eq 1 ] ||
    fail "upstream install is not idempotent"
[ "$(grep -c '^# BEGIN RAGEAUTH V2 STAGING LOCATION$' "$V1_ROOT/nginx/snippets/locations.conf")" -eq 1 ] ||
    fail "location install is not idempotent"
grep -q 'allow 203.0.113.11/32;' "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "allowlist update was not applied"
if grep -q 'allow 203.0.113.10/32;' "$V1_ROOT/nginx/snippets/locations.conf"; then
    fail "old allowlist remained after update"
fi

run_rollback
if grep -q 'RAGEAUTH V2 STAGING' "$V1_ROOT/nginx/nginx.conf" ||
   grep -q 'RAGEAUTH V2 STAGING' "$V1_ROOT/nginx/snippets/locations.conf"; then
    fail "rollback left a staging marker"
fi
grep -q '^location \^~ /loader-gateway/' "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "rollback removed the V1 Ragebyte route"
grep -q '^location \^~ /cod-loader-gateway/' "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "rollback removed the V1 COD route"

cp "$V1_ROOT/nginx/nginx.conf" "$TEST_ROOT/before-failed-install-nginx.conf"
cp "$V1_ROOT/nginx/snippets/locations.conf" "$TEST_ROOT/before-failed-install-locations.conf"
FAKE_NGINX_FAIL_ONCE=1 \
PATH="$FAKE_BIN:$PATH" \
FAKE_STATE="$FAKE_STATE" \
STAGING_ROOT="$STAGING_ROOT" \
V1_ROOT="$V1_ROOT" \
    sh "$ROOT/install-v2-staging-route.sh" 203.0.113.12/32 &&
    fail "the simulated Nginx validation failure unexpectedly succeeded"
cmp -s "$TEST_ROOT/before-failed-install-nginx.conf" "$V1_ROOT/nginx/nginx.conf" ||
    fail "failed install did not restore nginx.conf"
cmp -s "$TEST_ROOT/before-failed-install-locations.conf" "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "failed install did not restore locations.conf"

printf 'PASS: staging route install, update, rollback, and failure restoration\n'
