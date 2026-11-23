#!/bin/sh
set -eu

DEPLOY_ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
TEST_ROOT="$(mktemp -d)"
ROOT="$TEST_ROOT/root"
V1_ROOT="$TEST_ROOT/v1"
STAGING_ROOT="$TEST_ROOT/staging"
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
    "$ROOT/backups" "$V1_ROOT/nginx/snippets" \
    "$STAGING_ROOT" "$FAKE_BIN" "$FAKE_STATE"
cp "$DEPLOY_ROOT/deploy-v2-single-host.sh" "$ROOT/"
cp "$DEPLOY_ROOT/rollback-v2-single-host.sh" "$ROOT/"
cp "$DEPLOY_ROOT/docker-compose.v2-single-host.yml" "$ROOT/"
cp "$DEPLOY_ROOT/nginx-v2-single-host-upstream.conf" "$ROOT/"
cp "$DEPLOY_ROOT/nginx-v2-single-host-location.conf" "$ROOT/"
printf '%s\n' \
    'V2_GATEWAY_IMAGE=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
    'V2_REDIS_IMAGE=redis@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' \
    'V2_EDGE_IMAGE=nginx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' \
    'V2_EDGE_NETWORK=rageauth-v2-single-host-edge' \
    'V2_CORE_NETWORK=rageauth-v2-single-host-core' \
    'V2_TRUST_NETWORK=rageauth-v2-single-host-trust' \
    'V2_STATE_NETWORK=rageauth-v2-single-host-state' \
    'V2_EGRESS_NETWORK=rageauth-v2-single-host-egress' \
    'V1_CORE_NETWORK=test-v1-core' \
    >"$ROOT/.env.compose"
printf 'test ca\n' >"$ROOT/v2-edge-ca.pem"
printf '%s\n' \
    'RAGEAUTH_V2_BASE_URL=https://91.208.206.112:8443/v2-loader-gateway' \
    "RAGEAUTH_V2_TLS_CA_CERT_FILE=$ROOT/v2-edge-ca.pem" \
    >"$ROOT/public-sdk-config.env"
printf 'services: {}\n' >"$V1_ROOT/docker-compose.yaml"
printf 'DOMAIN_NAME=api.example.test\n' >"$V1_ROOT/.env"
printf 'services: {}\n' >"$STAGING_ROOT/docker-compose.v2-staging.yml"
printf 'V2_REDIS_PASSWORD=test\n' >"$STAGING_ROOT/.env.compose"

{
    printf '%s\n' \
        'resolver 127.0.0.11 valid=10s ipv6=off;' \
        'upstream rageauth_backend {' \
        '    server authgate-backend:8000 resolve;' \
        '}' \
        '# BEGIN RAGEAUTH V2 STAGING UPSTREAM' \
        'upstream rageauth_v2_staging_gateway {' \
        '    server rageauth-v2-staging-gateway:3000;' \
        '}' \
        '# END RAGEAUTH V2 STAGING UPSTREAM' \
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
        '}' \
        '# BEGIN RAGEAUTH V2 STAGING LOCATION' \
        'location ^~ /v2-loader-gateway/ {' \
        '    deny all;' \
        '}' \
        '# END RAGEAUTH V2 STAGING LOCATION' \
        'location / {' \
        '    proxy_pass http://rageauth_frontend;' \
        '}'
} >"$V1_ROOT/nginx/snippets/locations.conf"
cp "$V1_ROOT/nginx/nginx.conf" "$TEST_ROOT/original-nginx.conf"
cp "$V1_ROOT/nginx/snippets/locations.conf" "$TEST_ROOT/original-locations.conf"

printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'printf "PREFLIGHT_OK\n"' \
    >"$ROOT/preflight-v2-single-host.sh"
chmod +x "$ROOT/preflight-v2-single-host.sh"

cat >"$FAKE_BIN/docker" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$FAKE_STATE/docker-actions"
case "${1:-}" in
  compose)
    case " $* " in
      *" ps -q "*)
        eval "last=\${$#}"
        printf 'fake-%s\n' "$last"
        exit 0
        ;;
      *" up -d "*|*" stop "*|*" start "*|*" down "*) exit 0 ;;
    esac
    ;;
  inspect)
    case " $* " in
      *".Config.Image"*) exit 1 ;;
      *".State.Running"*) printf 'true\n'; exit 0 ;;
      *"NetworkSettings.Ports"*)
        [ "${FAKE_EDGE_BINDING:-valid}" != valid ] || printf '0.0.0.0:8443\n'
        exit 0
        ;;
      *"NetworkSettings.Networks"*) printf '{}\n'; exit 0 ;;
      *".State.Health"*) printf 'healthy\n'; exit 0 ;;
    esac
    ;;
  network)
    case "${2:-}" in
      inspect)
        case " $* " in
          *".Subnet"*"edge"*) printf '172.31.244.0/28\n' ;;
          *".Subnet"*"core"*) printf '172.31.245.0/28\n' ;;
          *".Subnet"*"trust"*) printf '172.31.246.0/28\n' ;;
          *".Subnet"*"state"*) printf '172.31.247.0/28\n' ;;
          *".Subnet"*"egress"*) printf '172.31.248.0/28\n' ;;
          *"enable_ip_masquerade"*"edge"*) printf 'false\n' ;;
          *".Driver"*) printf 'bridge\n' ;;
          *".Internal"*"edge"*) printf 'false\n' ;;
          *".Internal"*"egress"*) printf 'true\n' ;;
          *".Internal"*) printf 'true\n' ;;
        esac
        exit 0
        ;;
      connect|disconnect|rm|create) exit 0 ;;
    esac
    ;;
  exec)
    case " $* " in
      *" nginx -t"*)
        if [ "${FAKE_NGINX_FAIL_ONCE:-0}" = 1 ] &&
           [ ! -f "$FAKE_STATE/nginx-failed" ]; then
          : >"$FAKE_STATE/nginx-failed"
          exit 1
        fi
        exit 0
        ;;
      *"nginx -s reload"*|*"20-envsubst-on-templates.sh"*) exit 0 ;;
    esac
    ;;
  logs) exit 0 ;;
esac
printf 'unexpected docker call: %s\n' "$*" >&2
exit 1
EOF
chmod +x "$FAKE_BIN/docker"
printf '%s\n' '#!/bin/sh' 'printf 200' >"$FAKE_BIN/curl"
chmod +x "$FAKE_BIN/curl"

run_deploy() {
    PATH="$FAKE_BIN:$PATH" \
    FAKE_STATE="$FAKE_STATE" \
    SINGLE_HOST_ROOT="$ROOT" V1_ROOT="$V1_ROOT" STAGING_ROOT="$STAGING_ROOT" \
        sh "$ROOT/deploy-v2-single-host.sh"
}

run_rollback() {
    PATH="$FAKE_BIN:$PATH" \
    FAKE_STATE="$FAKE_STATE" \
    SINGLE_HOST_ROOT="$ROOT" V1_ROOT="$V1_ROOT" STAGING_ROOT="$STAGING_ROOT" \
        sh "$ROOT/rollback-v2-single-host.sh"
}

run_deploy
[ "$(grep -c '^# BEGIN RAGEAUTH V2 SINGLE HOST UPSTREAM$' "$V1_ROOT/nginx/nginx.conf")" -eq 1 ] ||
    fail "Single-host upstream marker was not installed exactly once"
[ "$(grep -c '^# BEGIN RAGEAUTH V2 SINGLE HOST LOCATION$' "$V1_ROOT/nginx/snippets/locations.conf")" -eq 1 ] ||
    fail "Single-host location marker was not installed exactly once"
! grep -q 'RAGEAUTH V2 STAGING' "$V1_ROOT/nginx/nginx.conf" ||
    fail "Staging upstream marker remained after promotion"
! grep -q 'RAGEAUTH V2 STAGING' "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "Staging location marker remained after promotion"
[ "$(grep -c '^location \^~ /v2-loader-gateway/' "$V1_ROOT/nginx/snippets/locations.conf")" -eq 1 ] ||
    fail "Promotion did not leave exactly one V2 route"

actions="$FAKE_STATE/docker-actions"
for service in redis-v2 signer-v2 audit-v2 v1-core-bridge core-adapter-a core-adapter-b gateway-a gateway-b edge-v2; do
    grep -q "up -d --no-deps --no-build --pull never $service" "$actions" ||
        fail "Deployment did not start $service explicitly"
done
grep -q 'enable_ip_masquerade.*rageauth-v2-single-host-edge' "$actions" ||
    fail "Deployment did not verify disabled IP masquerading on the public edge bridge"
grep -q 'NetworkSettings.Ports.*rageauth-v2-single-host-edge' "$actions" ||
    fail "Deployment did not verify the runtime public edge binding"
line() {
    grep -n "$1" "$actions" | head -n 1 | cut -d: -f1
}
[ "$(line 'pull never redis-v2')" -lt "$(line 'pull never signer-v2')" ] ||
    fail "Redis was not healthy before signer startup"
[ "$(line 'pull never v1-core-bridge')" -lt "$(line 'pull never core-adapter-a')" ] ||
    fail "V1 bridge was not healthy before adapter A"
[ "$(line 'pull never v1-core-bridge')" -lt "$(line 'pull never core-adapter-b')" ] ||
    fail "V1 bridge was not healthy before adapter B"
[ "$(line 'pull never core-adapter-a')" -lt "$(line 'pull never gateway-a')" ] ||
    fail "Adapter A was not healthy before gateway A"
[ "$(line 'pull never core-adapter-b')" -lt "$(line 'pull never gateway-b')" ] ||
    fail "Adapter B was not healthy before gateway B"
[ "$(line 'pull never gateway-a')" -lt "$(line 'pull never edge-v2')" ] ||
    fail "Gateway A was not healthy before the public V2 edge"
[ "$(line 'pull never gateway-b')" -lt "$(line 'pull never edge-v2')" ] ||
    fail "Gateway B was not healthy before the public V2 edge"
grep -q 'stop' "$actions" || fail "Restricted staging was not stopped after promotion"
if grep -Eq 'compose .* (up|down|restart|stop).*authgate' "$actions"; then
    fail "Deployment issued a V1 lifecycle command"
fi

run_rollback
cmp -s "$TEST_ROOT/original-nginx.conf" "$V1_ROOT/nginx/nginx.conf" ||
    fail "Rollback did not restore the exact upstream configuration"
cmp -s "$TEST_ROOT/original-locations.conf" "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "Rollback did not restore the exact location configuration"
grep -q '^location \^~ /loader-gateway/' "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "Rollback removed the V1 Ragebyte route"
grep -q '^location \^~ /cod-loader-gateway/' "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "Rollback removed the V1 COD route"

rm -f "$FAKE_STATE/nginx-failed"
cp "$TEST_ROOT/original-nginx.conf" "$V1_ROOT/nginx/nginx.conf"
cp "$TEST_ROOT/original-locations.conf" "$V1_ROOT/nginx/snippets/locations.conf"
sleep 1
FAKE_NGINX_FAIL_ONCE=1 run_deploy &&
    fail "Simulated Nginx validation failure unexpectedly succeeded"
cmp -s "$TEST_ROOT/original-nginx.conf" "$V1_ROOT/nginx/nginx.conf" ||
    fail "Failed deployment did not restore nginx.conf"
cmp -s "$TEST_ROOT/original-locations.conf" "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "Failed deployment did not restore locations.conf"

rm -f "$FAKE_STATE/nginx-failed"
cp "$TEST_ROOT/original-nginx.conf" "$V1_ROOT/nginx/nginx.conf"
cp "$TEST_ROOT/original-locations.conf" "$V1_ROOT/nginx/snippets/locations.conf"
sleep 1
FAKE_EDGE_BINDING=missing run_deploy &&
    fail "Deployment unexpectedly accepted a missing runtime 8443 binding"
cmp -s "$TEST_ROOT/original-nginx.conf" "$V1_ROOT/nginx/nginx.conf" ||
    fail "Missing edge binding changed nginx.conf"
cmp -s "$TEST_ROOT/original-locations.conf" "$V1_ROOT/nginx/snippets/locations.conf" ||
    fail "Missing edge binding changed locations.conf"

printf 'PASS: single-host promotion, V1 preservation, staging handoff, exact rollback\n'
