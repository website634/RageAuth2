#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
TEST_ROOT="$(mktemp -d)"
STAGING_ROOT="$TEST_ROOT/staging"
V1_ROOT="$TEST_ROOT/v1"
FAKE_BIN="$TEST_ROOT/bin"
FAKE_STATE="$TEST_ROOT/fake-state"
REQUEST_KEY="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
API_SECRET="staging_api_secret_not_for_production"

cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

install -d \
    "$STAGING_ROOT/source/gateway" \
    "$V1_ROOT" \
    "$FAKE_BIN" \
    "$FAKE_STATE"

cp "$ROOT/docker-compose.v2-staging.yml" "$STAGING_ROOT/"
printf 'FROM scratch\n' \
    >"$STAGING_ROOT/source/gateway/Dockerfile"
printf 'services: {}\n' >"$V1_ROOT/docker-compose.yaml"
printf '%s\n' \
    'LOADER_GATEWAY_RAGEAUTH_API_KEY=staging_api_key_123456789' \
    "LOADER_GATEWAY_RAGEAUTH_API_SECRET=$API_SECRET" \
    "LOADER_GATEWAY_RAGEAUTH_REQUEST_SIGNING_KEY=$REQUEST_KEY" \
    'LOADER_GATEWAY_RAGEAUTH_HOST_HEADER=api.ragebyte.xyz' \
    'DOMAIN_NAME=api.ragebyte.xyz' \
    >"$V1_ROOT/.env"

printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'case "${1:-} ${2:-}" in' \
    '    "compose "*)' \
    '        case " $* " in' \
    '            *" ps -q authgate-backend "*) printf "fake-backend\n"; exit 0 ;;' \
    '            *" config --quiet "*) printf "config\n" >>"$FAKE_STATE/actions"; exit 0 ;;' \
    '            *" build --pull gateway "*) printf "build\n" >>"$FAKE_STATE/actions"; exit 0 ;;' \
    '            *" up -d "*) printf "up\n" >>"$FAKE_STATE/actions"; exit 0 ;;' \
    '        esac' \
    '        ;;' \
    '    "inspect --format") printf "fake-network\n"; exit 0 ;;' \
    '    "network inspect")' \
    '        case " $* " in' \
    '            *" --format "*) printf "172.30.0.0/16\n" ;;' \
    '        esac' \
    '        exit 0' \
    '        ;;' \
    'esac' \
    'printf "unexpected docker call: %s\n" "$*" >&2' \
    'exit 1' \
    >"$FAKE_BIN/docker"
chmod +x "$FAKE_BIN/docker"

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

for command in chmod chown; do
    printf '%s\n' '#!/bin/sh' 'exit 0' >"$FAKE_BIN/$command"
    chmod +x "$FAKE_BIN/$command"
done

run_provision() {
    PATH="$FAKE_BIN:$PATH" \
    FAKE_STATE="$FAKE_STATE" \
    STAGING_ROOT="$STAGING_ROOT" \
    V1_ROOT="$V1_ROOT" \
        sh "$ROOT/provision-v2-staging.sh"
}

first_output="$(run_provision)"
printf '%s' "$first_output" | grep -q "$API_SECRET" &&
    fail "provisioning output exposed the API secret"

for file in \
    "$STAGING_ROOT/.env.compose" \
    "$STAGING_ROOT/secrets/generated.env" \
    "$STAGING_ROOT/secrets/gateway.env" \
    "$STAGING_ROOT/secrets/v2-signing-private.der" \
    "$STAGING_ROOT/secrets/admin-approval-private.pem" \
    "$STAGING_ROOT/public-sdk-config.env"
do
    [ -s "$file" ] || fail "expected generated file is missing: $file"
done

gateway_env="$STAGING_ROOT/secrets/gateway.env"
grep -q '^NODE_ENV=development$' "$gateway_env" ||
    fail "staging NODE_ENV was not enforced"
grep -q '^V2_ENABLED=true$' "$gateway_env" ||
    fail "V2 was not enabled"
grep -q '^LEGACY_PROTOCOL_ENABLED=false$' "$gateway_env" ||
    fail "legacy protocol was not disabled"
grep -q '^REDIS_URL=redis://:.*@redis:6379/0$' "$gateway_env" ||
    fail "dedicated Redis URL was not generated"
grep -q '^TRUSTED_PROXY_CIDRS=172.30.0.0/16$' "$gateway_env" ||
    fail "the V1 Docker subnet was not pinned"
grep -q '^RAGEAUTH_RESPONSE_SIGNING_KEY=$' "$gateway_env" ||
    fail "an unavailable response-signing key was fabricated"
grep -q '^RAGEAUTH_V2_SIGNING_PUBLIC_KEY_B64URL=.\+$' \
    "$STAGING_ROOT/public-sdk-config.env" ||
    fail "public V2 signing metadata was not generated"

cp "$STAGING_ROOT/secrets/generated.env" "$TEST_ROOT/generated-before.env"
cp "$STAGING_ROOT/secrets/v2-signing-private.der" "$TEST_ROOT/signing-before.der"
cp "$STAGING_ROOT/secrets/admin-approval-private.pem" "$TEST_ROOT/approval-before.pem"
second_output="$(run_provision)"
printf '%s' "$second_output" | grep -q "$API_SECRET" &&
    fail "repeat provisioning output exposed the API secret"
cmp -s "$TEST_ROOT/generated-before.env" "$STAGING_ROOT/secrets/generated.env" ||
    fail "repeat provisioning rotated generated secrets"
cmp -s "$TEST_ROOT/signing-before.der" "$STAGING_ROOT/secrets/v2-signing-private.der" ||
    fail "repeat provisioning rotated the V2 signing key"
cmp -s "$TEST_ROOT/approval-before.pem" "$STAGING_ROOT/secrets/admin-approval-private.pem" ||
    fail "repeat provisioning rotated the admin approval key"

grep -q '^config$' "$FAKE_STATE/actions" ||
    fail "Compose configuration validation was not requested"
grep -q '^build$' "$FAKE_STATE/actions" ||
    fail "gateway build was not requested"
grep -q '^up$' "$FAKE_STATE/actions" ||
    fail "staging startup was not requested"

printf 'PASS: VPS-only secret provisioning and repeat-run stability\n'
