#!/bin/sh
set -eu
umask 077

DEPLOY_SCRIPT="${1:-$(CDPATH= cd -- "$(dirname "$0")" && pwd)/deploy-v2-isolated.sh}"
TEST_ROOT="$(mktemp -d)"
FAKE_BIN="$TEST_ROOT/bin"
FUNCTIONS="$TEST_ROOT/functions.sh"
COUNT_FILE="$TEST_ROOT/curl-count"
TEST_CONTAINER=""

cleanup() {
    if [ -n "$TEST_CONTAINER" ] && command -v docker >/dev/null 2>&1; then
        docker rm -f "$TEST_CONTAINER" >/dev/null 2>&1 || true
    fi
    rm -rf "$TEST_ROOT"
}

fail_test() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

trap cleanup EXIT HUP INT TERM
[ -f "$DEPLOY_SCRIPT" ] && [ ! -L "$DEPLOY_SCRIPT" ] ||
    fail_test "The isolated deployment script is missing or unsafe"
install -d -m 0700 "$FAKE_BIN"

awk '
    $0 == "fail() {" || $0 == "wait_for_http_200() {" ||
        $0 == "replace_bind_mount_content() {" ||
        $0 == "strip_v2_block() {" || $0 == "render_nginx() {" ||
        $0 == "combine_nginx_template() {" ||
        $0 == "render_live_nginx_config() {" { capture = 1 }
    capture { print }
    capture && $0 == "}" { capture = 0 }
' "$DEPLOY_SCRIPT" >"$FUNCTIONS"
grep -Fq 'wait_for_http_200() {' "$FUNCTIONS" ||
    fail_test "The readiness function could not be extracted"
grep -Fq 'replace_bind_mount_content() {' "$FUNCTIONS" ||
    fail_test "The bind-mount update function could not be extracted"
grep -Fq 'strip_v2_block() {' "$FUNCTIONS" ||
    fail_test "The V2 block removal function could not be extracted"
grep -Fq 'render_nginx() {' "$FUNCTIONS" ||
    fail_test "The V2 route insertion function could not be extracted"
grep -Fq 'combine_nginx_template() {' "$FUNCTIONS" ||
    fail_test "The self-contained Nginx template function could not be extracted"

cat >"$FAKE_BIN/curl" <<'SH'
#!/bin/sh
set -eu
: "${FAKE_COUNT_FILE:?}"
count=0
[ ! -f "$FAKE_COUNT_FILE" ] || count="$(cat "$FAKE_COUNT_FILE")"
count=$((count + 1))
printf '%s\n' "$count" >"$FAKE_COUNT_FILE"
if [ -n "${FAKE_EXPECT_HOST:-}" ]; then
    case " $* " in
        *" -H Host: $FAKE_EXPECT_HOST "*) ;;
        *) exit 91 ;;
    esac
fi
case "${FAKE_MODE:-eventual}" in
    eventual)
        if [ "$count" -lt 3 ]; then
            printf 404
        else
            printf 200
        fi
        ;;
    never) printf 204 ;;
    *) exit 92 ;;
esac
SH
cat >"$FAKE_BIN/sleep" <<'SH'
#!/bin/sh
exit 0
SH
chmod 0500 "$FAKE_BIN/curl" "$FAKE_BIN/sleep"

PATH="$FAKE_BIN:$PATH" \
FAKE_COUNT_FILE="$COUNT_FILE" \
FAKE_EXPECT_HOST=api.ragebyte.xyz \
FAKE_MODE=eventual \
    sh -c '. "$1"; wait_for_http_200 test http://127.0.0.1/test api.ragebyte.xyz' \
    sh "$FUNCTIONS"
[ "$(cat "$COUNT_FILE")" -eq 3 ] ||
    fail_test "Readiness did not retry until HTTP 200"

rm -f "$COUNT_FILE"
if PATH="$FAKE_BIN:$PATH" \
    FAKE_COUNT_FILE="$COUNT_FILE" \
    FAKE_MODE=never \
        sh -c '. "$1"; wait_for_http_200 test https://example.invalid/test' \
        sh "$FUNCTIONS" >/dev/null 2>&1; then
    fail_test "Readiness accepted a non-200 response"
fi
[ "$(cat "$COUNT_FILE")" -eq 30 ] ||
    fail_test "Readiness did not enforce its bounded retry count"

printf 'old-content\n' >"$TEST_ROOT/mounted"
ln "$TEST_ROOT/mounted" "$TEST_ROOT/container-view"
printf 'new-content\n' >"$TEST_ROOT/candidate"
inode_before="$(stat -c '%d:%i' "$TEST_ROOT/mounted")"
sh -c '. "$1"; replace_bind_mount_content "$2" "$3"' \
    sh "$FUNCTIONS" "$TEST_ROOT/candidate" "$TEST_ROOT/mounted"
inode_after="$(stat -c '%d:%i' "$TEST_ROOT/mounted")"
[ "$inode_before" = "$inode_after" ] ||
    fail_test "The bind-mount update replaced the target inode"
cmp -s "$TEST_ROOT/candidate" "$TEST_ROOT/container-view" ||
    fail_test "The pinned container view did not receive the candidate content"

cat >"$TEST_ROOT/base-nginx.conf" <<'NGINX'
worker_processes auto;
map $HTTPS_ENABLED $https_redirect {
    default 0;
}
NGINX
cat >"$TEST_ROOT/base-locations.conf" <<'NGINX'
location / {
    proxy_pass http://frontend;
}
NGINX
cat >"$TEST_ROOT/v2-upstream.conf" <<'NGINX'
# BEGIN RAGEAUTH V2 ISOLATED UPSTREAM
upstream rageauth_v2_isolated_gateway {
    server 10.66.0.10:3000;
}
# END RAGEAUTH V2 ISOLATED UPSTREAM
NGINX
cat >"$TEST_ROOT/v2-location.conf" <<'NGINX'
# BEGIN RAGEAUTH V2 ISOLATED LOCATION
location ^~ /v2-admin/ {
    proxy_pass http://rageauth_v2_isolated_portal;
}
# END RAGEAUTH V2 ISOLATED LOCATION
NGINX
UPSTREAM_BLOCK="$TEST_ROOT/v2-upstream.conf" \
LOCATION_BLOCK="$TEST_ROOT/v2-location.conf" \
    sh -c '. "$1"; render_nginx "$2" "$3" "$4" "$5"' \
    sh "$FUNCTIONS" "$TEST_ROOT/base-nginx.conf" \
    "$TEST_ROOT/base-locations.conf" "$TEST_ROOT/rendered-nginx.conf" \
    "$TEST_ROOT/rendered-locations.conf"
sh -c '. "$1"; strip_v2_block UPSTREAM "$2"' \
    sh "$FUNCTIONS" "$TEST_ROOT/rendered-nginx.conf" \
    >"$TEST_ROOT/roundtrip-nginx.conf"
sh -c '. "$1"; strip_v2_block LOCATION "$2"' \
    sh "$FUNCTIONS" "$TEST_ROOT/rendered-locations.conf" \
    >"$TEST_ROOT/roundtrip-locations.conf"
cmp -s "$TEST_ROOT/base-nginx.conf" "$TEST_ROOT/roundtrip-nginx.conf" ||
    fail_test "V2 upstream insertion changed non-V2 Nginx bytes"
cmp -s "$TEST_ROOT/base-locations.conf" "$TEST_ROOT/roundtrip-locations.conf" ||
    fail_test "V2 route insertion changed non-V2 location bytes"

cat >"$TEST_ROOT/nginx.template" <<'NGINX'
events {}
http {
    server {
        listen 80;
        include /etc/nginx/snippets/locations.conf;
    }
    server {
        listen 8443;
        include /etc/nginx/snippets/locations.conf;
    }
}
NGINX
cat >"$TEST_ROOT/locations.conf" <<'NGINX'
location ^~ /v2-admin/ {
    proxy_pass http://rageauth_v2_isolated_portal;
}
NGINX
sh -c '. "$1"; combine_nginx_template "$2" "$3" "$4"' \
    sh "$FUNCTIONS" "$TEST_ROOT/nginx.template" "$TEST_ROOT/locations.conf" \
    "$TEST_ROOT/nginx.combined"
[ "$(grep -Fc 'location ^~ /v2-admin/' "$TEST_ROOT/nginx.combined")" -eq 2 ] ||
    fail_test "The self-contained Nginx template did not populate every server block"
if grep -Fq 'include /etc/nginx/snippets/locations.conf;' "$TEST_ROOT/nginx.combined"; then
    fail_test "The self-contained Nginx template retained the stale bind mount"
fi

live_render=skipped
if [ -n "${V2_RC6_TEST_NGINX_IMAGE:-}" ]; then
    printf '%s' "$V2_RC6_TEST_NGINX_IMAGE" |
        grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$' ||
        fail_test "The Nginx integration-test image is not digest pinned"
    command -v docker >/dev/null 2>&1 ||
        fail_test "Docker is required for the live Nginx render test"
    TEST_CONTAINER="rageauth-v2-route-readiness-$$"
    docker run --detach --rm --pull never --name "$TEST_CONTAINER" \
        --network none --security-opt no-new-privileges \
        --pids-limit 64 --memory 96m --env QA_TEXT=ready \
        "$V2_RC6_TEST_NGINX_IMAGE" >/dev/null
    cat >"$TEST_ROOT/live.template" <<'NGINX'
server {
    listen 8080;
    include /etc/nginx/snippets/locations.conf;
}
NGINX
    cat >"$TEST_ROOT/live.locations" <<'NGINX'
location = /v2-admin/probe {
    default_type text/plain;
    return 200 "${QA_TEXT}";
}
NGINX
    sh -c '. "$1"; render_live_nginx_config "$2" "$3" "$4"' \
        sh "$FUNCTIONS" "$TEST_ROOT/live.template" "$TEST_ROOT/live.locations" \
        "$TEST_CONTAINER"
    docker exec "$TEST_CONTAINER" nginx -t >/dev/null
    docker exec "$TEST_CONTAINER" nginx -s reload >/dev/null
    attempts=0
    body=""
    while [ "$attempts" -lt 20 ]; do
        body="$(docker exec "$TEST_CONTAINER" \
            wget -q -T 2 -O - http://127.0.0.1:8080/v2-admin/probe 2>/dev/null || true)"
        [ "$body" = ready ] && break
        attempts=$((attempts + 1))
        sleep 1
    done
    [ "$body" = ready ] ||
        fail_test "The live self-contained Nginx route did not become ready"
    docker rm -f "$TEST_CONTAINER" >/dev/null
    TEST_CONTAINER=""
    live_render=passed
fi

printf 'V2_ROUTE_READINESS_TEST_OK retries=3 deadline_attempts=30 exact_status=200 bind_inode=preserved exact_roundtrip=passed inline_locations=2 live_render=%s\n' "$live_render"
