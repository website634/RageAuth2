#!/bin/sh
set -eu
umask 077

SOURCE_ROOT="${V2_RC6_SOURCE_ROOT:-/srv/rageauth-v2-isolated/source}"
BUILD_ROOT="${V2_RC6_BUILD_ROOT:-/opt/rageauth-v2-isolated-build}"
RELEASE_ID="${V2_RC6_RELEASE_ID:-$(date -u '+%Y%m%dT%H%M%SZ')}"
PYTHON_BASE_IMAGE="${V2_RC6_PYTHON_BASE_IMAGE:-python@sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df}"
NODE_BASE_IMAGE="${V2_RC6_NODE_BASE_IMAGE:-node@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2}"
POSTGRES_BASE_IMAGE="${V2_RC6_POSTGRES_BASE_IMAGE:-postgres@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777}"
REDIS_IMAGE="${V2_RC6_REDIS_IMAGE:-redis@sha256:5cca2f8a01ef2264c52dac86f14ec6a5abe973a93331e1b62522cfc5e63e4691}"
NGINX_IMAGE="${V2_RC6_NGINX_IMAGE:-nginx@sha256:97d490c12ba55b4946b01546d1c3ed324e8d41ab1c9fcb2a616aa470620e5b46}"
RELEASE_ROOT="$BUILD_ROOT/releases/$RELEASE_ID"
SIGNING_KEY="$BUILD_ROOT/offline/release-signing-private.pem"
SIGNING_PASSPHRASE="$BUILD_ROOT/offline/release-signing-passphrase"
gateway_test=""
backend_test=""
postgres_probe=""

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

cleanup() {
    if [ -n "$postgres_probe" ]; then
        docker rm -f "$postgres_probe" >/dev/null 2>&1 || true
    fi
    for image in "$gateway_test" "$backend_test"; do
        [ -z "$image" ] || docker image rm -f "$image" >/dev/null 2>&1 || true
    done
}

require_image() {
    name="$1"
    image="$2"
    printf '%s' "$image" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$' ||
        fail "$name must use a repository digest"
    docker image inspect "$image" >/dev/null 2>&1 ||
        fail "$name is not present locally: $image"
}

image_id() {
    value="$(docker image inspect --format '{{.Id}}' "$1")"
    printf '%s' "$value" | grep -Eq '^sha256:[0-9a-f]{64}$' ||
        fail "Docker did not return an immutable image ID for $1"
    printf '%s' "$value"
}

scan_image() {
    name="$1"
    image="$2"
    trivy image --quiet --format json \
        --output "$RELEASE_ROOT/trivy-$name.json" "$image"
    trivy image --quiet --severity CRITICAL --exit-code 1 "$image"
    trivy image --quiet --severity HIGH --ignore-unfixed --exit-code 1 "$image"
    syft "$image" -q -o "spdx-json=$RELEASE_ROOT/sbom-$name.spdx.json"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
for command in awk cat chmod date docker find grep id install openssl seq sh sha256sum sleep sort syft tar trivy xargs; do
    require_command "$command"
done
[ "$(trivy --version | awk '/^Version:/ {print $2; exit}')" = 0.70.0 ] ||
    fail "Trivy must be the reviewed 0.70.0 build"
[ "$(syft version | awk '/^Version:/ {print $2; exit}')" = 1.44.0 ] ||
    fail "Syft must be the reviewed 1.44.0 build"
printf '%s' "$RELEASE_ID" | grep -Eq '^[0-9A-Za-z._-]{8,64}$' ||
    fail "Release ID has an invalid format"
[ -d "$SOURCE_ROOT" ] && [ ! -L "$SOURCE_ROOT" ] || fail "Source root is unsafe"
[ -z "$(find "$SOURCE_ROOT" -xdev -type l -print -quit)" ] ||
    fail "Release source must not contain symbolic links"
for file in \
    gateway/Dockerfile gateway/pnpm-lock.yaml \
    control-plane/backend/Dockerfile.authgate-backend \
    control-plane/backend/requirements.txt \
    control-plane/frontend/Dockerfile.authgate-frontend \
    control-plane/frontend/package-lock.json \
    deploy/Dockerfile.postgres-v2 \
    deploy/docker-compose.v2-isolated.yml \
    deploy/docker-compose.v2-cod.yml \
    deploy/provision-v2-isolated.sh \
    deploy/provision-v2-cod.sh \
    deploy/preflight-v2-isolated.sh \
    deploy/deploy-v2-isolated.sh \
    deploy/deploy-v2-cod.sh \
    deploy/activate-v2-cod-domain-route.sh \
    deploy/upgrade-v2-isolated-release.sh \
    deploy/test-v2-isolated-upgrade-migration.sh \
    deploy/test-v2-isolated-route-readiness.sh \
    deploy/rollback-v2-isolated.sh \
    deploy/isolated-public-edge-nginx.conf \
    deploy/isolated-admin-bridge-cod-nginx.conf \
    deploy/isrg-root-x1.pem \
    deploy/nginx-v2-isolated-location.conf \
    control-plane/backend/authgate/entrypoints/fastapi/api/ui_admin/admin_accounts.py \
    control-plane/backend/authgate/entrypoints/scripts/export_v2_application_credentials.py \
    .release-commit
do
    [ -f "$SOURCE_ROOT/$file" ] && [ ! -L "$SOURCE_ROOT/$file" ] ||
        fail "Required release source is missing: $file"
done
for script in \
    deploy/provision-v2-isolated.sh \
    deploy/provision-v2-cod.sh \
    deploy/preflight-v2-isolated.sh \
    deploy/deploy-v2-isolated.sh \
    deploy/deploy-v2-cod.sh \
    deploy/activate-v2-cod-domain-route.sh \
    deploy/upgrade-v2-isolated-release.sh \
    deploy/test-v2-isolated-route-readiness.sh \
    deploy/rollback-v2-isolated.sh
do
    sh -n "$SOURCE_ROOT/$script" || fail "Release script has invalid shell syntax: $script"
done
sh "$SOURCE_ROOT/deploy/test-v2-isolated-upgrade-migration.sh" \
    "$SOURCE_ROOT/deploy/upgrade-v2-isolated-release.sh" ||
    fail "The isolated upgrade runtime migration test failed"
V2_RC6_TEST_NGINX_IMAGE="$NGINX_IMAGE" \
sh "$SOURCE_ROOT/deploy/test-v2-isolated-route-readiness.sh" \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated public-route readiness test failed"
grep -Fq "'audit-record-key:LOG_MONITOR_HASH_KEY'" \
    "$SOURCE_ROOT/deploy/provision-v2-isolated.sh" ||
    fail "The isolated gateway and audit collector do not share an audit-record key"
grep -Fq 'Gateway audit-record and collector verification keys differ' \
    "$SOURCE_ROOT/deploy/preflight-v2-isolated.sh" ||
    fail "The isolated preflight does not verify the audit-record key contract"
grep -Fq 'enable_ip_masquerade=false' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated direct edge does not disable outbound masquerading"
grep -Fq 'portal-edge public-edge core-bridge admin-bridge' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not refresh bind-mounted edge configurations"
grep -Fq 'V2_RC6_HOST_EDGE_NETWORK=rageauth-v2-isolated-host-edge' \
    "$SOURCE_ROOT/deploy/provision-v2-isolated.sh" ||
    fail "The isolated host-edge network is not provisioned"
grep -Fq 'v2-host-edge:' \
    "$SOURCE_ROOT/deploy/docker-compose.v2-isolated.yml" ||
    fail "The isolated public edge is missing its dedicated host network"
grep -Fq 'proxy_pass http://v2_backend/v2-control-api/ui/admin/auth/token;' \
    "$SOURCE_ROOT/deploy/isolated-portal-edge-nginx.conf" ||
    fail "The isolated portal does not preserve the backend root path"
grep -Fq 'V2 portal protected-route redirect is invalid' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not verify the portal auth redirect"
grep -Fq 'wait_for_http_200 "V2 origin admin route"' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not wait for the reloaded V2 admin route"
grep -Fq 'wait_for_http_200 "V1 backend route"' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not recheck V1 after route activation"
grep -Fq 'replace_bind_mount_content "$new_nginx" "$NGINX_CONF"' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not preserve the V1 Nginx bind-mount inode"
grep -Fq 'render_live_nginx_config "$new_nginx" "$new_locations"' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not render a self-contained live V1 Nginx configuration"
grep -Fq 'AUTH_SESSION_COOKIE_NAME' \
    "$SOURCE_ROOT/control-plane/frontend/src/middleware.ts" ||
    fail "The V2 portal middleware does not share the configured session cookie"
grep -Fq 'V2 portal authenticated-session contract failed' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not verify an authenticated portal session"
grep -Fq 'V2 administrator token validation flow failed' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not verify the normal administrator JWT path"
grep -Fq 'V2 control-plane identity check failed' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not verify its persistent control-plane identity"
if grep -Fq 'V2 database is not fresh' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh"; then
    fail "The isolated deployment must support persistent production data"
fi
if grep -Fq 'offline/admin-password' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" \
    "$SOURCE_ROOT/deploy/deploy-v2-cod.sh"; then
    fail "The isolated deployment must not depend on retained plaintext administrator credentials"
fi
grep -Fq 'Call of Duty V2 portal gateway control failed' \
    "$SOURCE_ROOT/deploy/deploy-v2-cod.sh" ||
    fail "The COD deployment does not verify its portal control boundary"
grep -Fq 'V2_SCOPED_ADMIN_ACCOUNTS_FILE:/run/rageauth-v2-cod-control-secrets/scoped-admin-accounts.json' \
    "$SOURCE_ROOT/deploy/provision-v2-cod.sh" ||
    fail "The COD control plane does not isolate scoped administrator credentials"
grep -Fq 'set_env "$PRIMARY_ROOT/config/backend.env" LICENSE_GATE_ALLOWED_APPLICATION_IDS' \
    "$SOURCE_ROOT/deploy/provision-v2-cod.sh" ||
    fail "The primary V2 control plane does not allow COD license-gate operations"
grep -Fq '"LICENSE_GATE_ALLOWED_APPLICATION_IDS:$APPLICATION_ID"' \
    "$SOURCE_ROOT/deploy/provision-v2-cod.sh" ||
    fail "The COD control plane does not allow its license-gate operations"
grep -Fq 'ui_admin_app_auth_dependency=auth.authorize_admin_request' \
    "$SOURCE_ROOT/control-plane/backend/authgate/entrypoints/asgi.py" ||
    fail "The V2 control plane does not enforce scoped administrator authorization"
grep -Fq 'actor_username=current_admin.username' \
    "$SOURCE_ROOT/control-plane/backend/authgate/entrypoints/fastapi/api/ui_admin/endpoints/v2_control.py" ||
    fail "The V2 sensitive-action flow is not bound to the requesting administrator"
grep -Fq 'primary_account.scope == "global"' \
    "$SOURCE_ROOT/control-plane/backend/authgate/entrypoints/fastapi/api/ui_admin/v2_gateway_client.py" ||
    fail "The V2 primary-administrator step-up boundary is missing"
grep -Fq 'V2 portal canonical-root redirect is invalid' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not verify the canonical V2 portal root"
if grep -R -Fq 'redirect(publicPath(' \
    "$SOURCE_ROOT/control-plane/frontend/src/app"; then
    fail "A server redirect pre-applies the Next.js public base path"
fi
grep -Fq 'LOG_MONITOR_CONFIG_REDIS_URL_FILE=/run/rageauth-v2-control-secrets/log-monitor-config-redis-url' \
    "$SOURCE_ROOT/deploy/provision-v2-isolated.sh" ||
    fail "The isolated portal monitoring store is not file-backed"
grep -Fq 'user monitoring on' \
    "$SOURCE_ROOT/deploy/provision-v2-isolated.sh" ||
    fail "The isolated portal monitoring store lacks a dedicated Redis principal"
grep -Fq 'resetchannels &rq:*' \
    "$SOURCE_ROOT/deploy/provision-v2-isolated.sh" ||
    fail "The isolated worker Redis principal lacks its RQ channel scope"
grep -Fq 'pubsub.subscribe("rq:pubsub:healthcheck")' \
    "$SOURCE_ROOT/deploy/docker-compose.v2-isolated.yml" ||
    fail "The isolated worker healthcheck does not verify RQ pub/sub"
grep -Fq "psql -X -v ON_ERROR_STOP=1 -h /run/postgresql" \
    "$SOURCE_ROOT/deploy/docker-compose.v2-isolated.yml" ||
    fail "The isolated PostgreSQL healthcheck does not execute a local SQL query"
grep -Fq 'apply_monitoring_runtime_migration' \
    "$SOURCE_ROOT/deploy/upgrade-v2-isolated-release.sh" ||
    fail "The isolated upgrade cannot migrate the monitoring runtime"
grep -Fq 'apply_application_manifest_runtime_migration' \
    "$SOURCE_ROOT/deploy/upgrade-v2-isolated-release.sh" ||
    fail "The isolated upgrade cannot migrate the application declaration manifest"
grep -Fq 'restore_optional_file monitoring-redis' \
    "$SOURCE_ROOT/deploy/upgrade-v2-isolated-release.sh" ||
    fail "The isolated upgrade cannot roll back monitoring credentials"
grep -Fq 'replace_bind_mount_content "$BACKUP/v1/nginx.conf"' \
    "$SOURCE_ROOT/deploy/upgrade-v2-isolated-release.sh" ||
    fail "The isolated upgrade cannot restore the live V1 Nginx bind mount"
grep -Fq 'render_live_nginx_config "$V1_ROOT/nginx/nginx.conf"' \
    "$SOURCE_ROOT/deploy/upgrade-v2-isolated-release.sh" ||
    fail "The isolated upgrade rollback does not restore the live V1 Nginx configuration"
grep -Fq 'restart redis-control-v2' \
    "$SOURCE_ROOT/deploy/upgrade-v2-isolated-release.sh" ||
    fail "The isolated upgrade does not reload the monitoring Redis ACL"
grep -Fq 'monitoring_config_status' \
    "$SOURCE_ROOT/deploy/deploy-v2-isolated.sh" ||
    fail "The isolated deployment does not verify portal monitoring storage"
grep -Fq 'proxy_pass http://v2_core_backend/v2-control-api/integration/;' \
    "$SOURCE_ROOT/deploy/isolated-core-bridge-nginx.conf" ||
    fail "The isolated core bridge does not preserve the backend root path"
grep -Fq 'location ^~ /v2-control-api/integration/' \
    "$SOURCE_ROOT/deploy/isolated-core-bridge-nginx.conf" ||
    fail "The isolated core bridge does not expose the signed backend path"
grep -Fq 'CORE_ADAPTER_UPSTREAM_BASE_URL=https://core-bridge:3240/v2-control-api/integration/' \
    "$SOURCE_ROOT/deploy/provision-v2-isolated.sh" ||
    fail "The isolated core adapter does not sign the backend root path"
grep -Fq '233c615d-3697-46d2-aef4-3d4a90c8483e' \
    "$SOURCE_ROOT/deploy/provision-v2-cod.sh" ||
    fail "The COD provisioner is missing its reviewed V2 application identity"
grep -Fq 'V2_EXPORT_APPLICATION_ID' \
    "$SOURCE_ROOT/deploy/docker-compose.v2-cod.yml" ||
    fail "The COD gateway does not use the declared credential exporter"
grep -Fq 'location = /v2-cod-loader-gateway/admin {' \
    "$SOURCE_ROOT/deploy/isolated-public-edge-nginx.conf" ||
    fail "The COD public gateway does not hide its administration boundary"
grep -Fq 'allow 10.66.6.10;' \
    "$SOURCE_ROOT/deploy/isolated-core-bridge-nginx.conf" ||
    fail "The isolated core bridge does not declare the COD adapter boundary"
for assignment in \
    'RAGEAUTH_BACKUP_BASE_URL: https://core-adapter-b:3100/api/integration/' \
    'RAGEAUTH_BACKUP_HEALTH_URL: https://core-adapter-b:3100/health/ready' \
    'RAGEAUTH_BACKUP_BASE_URL: https://core-adapter-a:3100/api/integration/' \
    'RAGEAUTH_BACKUP_HEALTH_URL: https://core-adapter-a:3100/health/ready'
do
    grep -Fq "$assignment" "$SOURCE_ROOT/deploy/docker-compose.v2-isolated.yml" ||
        fail "The isolated gateways do not have reciprocal core-adapter failover"
done
for edge_config in \
    "$SOURCE_ROOT/deploy/isolated-public-edge-nginx.conf" \
    "$SOURCE_ROOT/deploy/nginx-v2-isolated-location.conf"
do
    grep -Fq 'location = /v2-loader-gateway/v2/auth/login {' "$edge_config" ||
        fail "The isolated edge is missing the bounded V2 login route"
    grep -Fq 'location = /v2-loader-gateway/v2/auth/challenge {' "$edge_config" ||
        fail "The isolated edge is missing the failover-safe V2 challenge route"
    grep -Fq 'location = /v2-cod-loader-gateway/v2/auth/login {' "$edge_config" ||
        fail "The isolated edge is missing the bounded COD V2 login route"
    grep -Fq 'location = /v2-cod-loader-gateway/v2/auth/challenge {' "$edge_config" ||
        fail "The isolated edge is missing the failover-safe COD V2 challenge route"
    grep -Fq 'location = /v2-cod-loader-gateway/admin {' "$edge_config" ||
        fail "The isolated edge exposes the COD V2 administration boundary"
    expected_login_limits=2
    expected_default_limits=4
    expected_failure_rules=4
    expected_challenge_rules=2
    if [ "$edge_config" = "$SOURCE_ROOT/deploy/isolated-public-edge-nginx.conf" ]; then
        expected_default_limits=3
    fi
    [ "$(grep -Fc 'client_max_body_size 1200k;' "$edge_config")" -eq "$expected_login_limits" ] ||
        fail "The isolated edge login body limit is not exact"
    [ "$(grep -Fc 'client_max_body_size 16k;' "$edge_config")" -eq "$expected_default_limits" ] ||
        fail "The isolated edge default body limit is not exact"
    [ "$(grep -Fc 'proxy_next_upstream error timeout http_502 http_504;' "$edge_config")" -eq "$expected_failure_rules" ] ||
        fail "The isolated edge does not quarantine failed gateway dependencies"
    [ "$(grep -Fc 'proxy_next_upstream error timeout http_502 http_504 non_idempotent;' "$edge_config")" -eq "$expected_challenge_rules" ] ||
        fail "The isolated edge does not safely retry the pre-commit challenge"
    [ "$(grep -Fc 'http_503' "$edge_config")" -eq 0 ] ||
        fail "The isolated edge must preserve signed gateway 503 responses"
done
[ "$(grep -Fc 'max_fails=1 fail_timeout=10s' "$SOURCE_ROOT/deploy/isolated-public-edge-nginx.conf")" -eq 4 ] ||
    fail "The isolated direct edge does not fail over after one dependency failure"
[ "$(grep -Fc 'max_fails=1 fail_timeout=10s' "$SOURCE_ROOT/deploy/nginx-v2-isolated-upstream.conf")" -eq 4 ] ||
    fail "The shared edge does not fail over after one dependency failure"
for image in "$PYTHON_BASE_IMAGE" "$NODE_BASE_IMAGE" "$POSTGRES_BASE_IMAGE" "$REDIS_IMAGE" "$NGINX_IMAGE"; do
    docker image inspect "$image" >/dev/null 2>&1 ||
        fail "Pinned base or infrastructure image is missing: $image"
done
require_image V2_RC6_PYTHON_BASE_IMAGE "$PYTHON_BASE_IMAGE"
require_image V2_RC6_NODE_BASE_IMAGE "$NODE_BASE_IMAGE"
require_image V2_RC6_POSTGRES_BASE_IMAGE "$POSTGRES_BASE_IMAGE"
require_image V2_RC6_REDIS_IMAGE "$REDIS_IMAGE"
require_image V2_RC6_NGINX_IMAGE "$NGINX_IMAGE"

[ ! -e "$RELEASE_ROOT" ] || fail "Release already exists: $RELEASE_ROOT"
install -d -o root -g root -m 0700 "$BUILD_ROOT/offline" "$RELEASE_ROOT"
if [ ! -e "$SIGNING_KEY" ] && [ ! -e "$SIGNING_PASSPHRASE" ]; then
    openssl rand -hex 32 >"$SIGNING_PASSPHRASE"
    openssl genpkey -algorithm ED25519 -aes-256-cbc \
        -pass "file:$SIGNING_PASSPHRASE" -out "$SIGNING_KEY"
    chmod 0400 "$SIGNING_KEY" "$SIGNING_PASSPHRASE"
fi
[ -f "$SIGNING_KEY" ] && [ ! -L "$SIGNING_KEY" ] &&
    [ -f "$SIGNING_PASSPHRASE" ] && [ ! -L "$SIGNING_PASSPHRASE" ] ||
    fail "Release signing material is incomplete"
openssl pkey -in "$SIGNING_KEY" -passin "file:$SIGNING_PASSPHRASE" \
    -noout >/dev/null 2>&1 || fail "Release signing key cannot be opened"

gateway_test="rageauth/v2-isolated-gateway-test:$RELEASE_ID"
backend_test="rageauth/v2-isolated-backend-test:$RELEASE_ID"
gateway_tag="rageauth/v2-isolated-gateway:$RELEASE_ID"
backend_tag="rageauth/v2-isolated-backend:$RELEASE_ID"
frontend_tag="rageauth/v2-isolated-frontend:$RELEASE_ID"
postgres_tag="rageauth/v2-isolated-postgres:$RELEASE_ID"

docker build --pull=false --target test --tag "$gateway_test" \
    "$SOURCE_ROOT/gateway"
docker run --rm --network none --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 256 --memory 768m \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
    "$gateway_test"

docker build --pull=false --target test --tag "$backend_test" \
    --build-arg "PYTHON_BASE_IMAGE=$PYTHON_BASE_IMAGE" \
    -f "$SOURCE_ROOT/control-plane/backend/Dockerfile.authgate-backend" \
    "$SOURCE_ROOT/control-plane/backend"
docker run --rm --network none --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 256 --memory 768m \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
    "$backend_test"

created="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
docker build --pull=false --target runtime --tag "$gateway_tag" \
    --label org.opencontainers.image.title='RageAuth V2 Isolated Gateway' \
    --label "org.opencontainers.image.version=$RELEASE_ID" \
    --label "org.opencontainers.image.created=$created" \
    "$SOURCE_ROOT/gateway"
docker build --pull=false --target runtime --tag "$backend_tag" \
    --build-arg "PYTHON_BASE_IMAGE=$PYTHON_BASE_IMAGE" \
    --label org.opencontainers.image.title='RageAuth V2 Isolated Control Plane' \
    --label "org.opencontainers.image.version=$RELEASE_ID" \
    --label "org.opencontainers.image.created=$created" \
    -f "$SOURCE_ROOT/control-plane/backend/Dockerfile.authgate-backend" \
    "$SOURCE_ROOT/control-plane/backend"
docker build --pull=false --target runtime --tag "$frontend_tag" \
    --build-arg "NODE_BASE_IMAGE=$NODE_BASE_IMAGE" \
    --build-arg NEXT_PUBLIC_BASE_PATH=/v2-admin \
    --build-arg NEXT_PUBLIC_API_PREFIX=/v2-control-api \
    --label org.opencontainers.image.title='RageAuth V2 Isolated Admin Portal' \
    --label "org.opencontainers.image.version=$RELEASE_ID" \
    --label "org.opencontainers.image.created=$created" \
    -f "$SOURCE_ROOT/control-plane/frontend/Dockerfile.authgate-frontend" \
    "$SOURCE_ROOT/control-plane/frontend"
docker build --pull=false --tag "$postgres_tag" \
    --build-arg "POSTGRES_BASE_IMAGE=$POSTGRES_BASE_IMAGE" \
    --label org.opencontainers.image.title='RageAuth V2 Isolated Postgres' \
    --label "org.opencontainers.image.version=$RELEASE_ID" \
    --label "org.opencontainers.image.created=$created" \
    -f "$SOURCE_ROOT/deploy/Dockerfile.postgres-v2" \
    "$SOURCE_ROOT/deploy"

for mapping in "$gateway_tag:gateway" "$backend_tag:backend" "$frontend_tag:frontend"; do
    image="${mapping%:*}"
    name="${mapping##*:}"
    [ "$(docker image inspect --format '{{.Config.User}}' "$image")" = '10001:10001' ] ||
        fail "$name runtime image is not configured for UID 10001"
    scan_image "$name" "$image"
done
[ "$(docker image inspect --format '{{.Config.User}}' "$postgres_tag")" = '70:70' ] ||
    fail "postgres runtime image is not configured for UID 70"
docker run --rm --network none --entrypoint sh "$postgres_tag" \
    -ec 'test "$(id -u):$(id -g)" = 70:70; test ! -e /usr/local/bin/gosu'
postgres_probe="rageauth-v2-postgres-probe-$RELEASE_ID"
docker run --detach --rm --name "$postgres_probe" --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 384m \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,uid=70,gid=70,mode=1770 \
    --tmpfs /run/postgresql:rw,noexec,nosuid,nodev,size=4m,uid=70,gid=70,mode=0770 \
    --tmpfs /var/lib/postgresql/data:rw,noexec,nosuid,nodev,size=128m,uid=70,gid=70,mode=0700 \
    --env PGDATA=/var/lib/postgresql/data/pgdata \
    --env POSTGRES_DB=rageauth_v2_probe \
    --env POSTGRES_USER=rageauth_v2_probe \
    --env POSTGRES_HOST_AUTH_METHOD=trust \
    "$postgres_tag" >/dev/null
postgres_stable_checks=0
for attempt in $(seq 1 90); do
    if docker exec "$postgres_probe" sh -ec \
        'test "$(cat /proc/1/comm)" = postgres' >/dev/null 2>&1 &&
        docker exec "$postgres_probe" pg_isready -q \
            -U rageauth_v2_probe -d rageauth_v2_probe; then
        postgres_stable_checks=$((postgres_stable_checks + 1))
        [ "$postgres_stable_checks" -ge 3 ] && break
    else
        postgres_stable_checks=0
    fi
    docker inspect "$postgres_probe" >/dev/null 2>&1 ||
        fail "hardened postgres probe exited during initialization"
    sleep 1
done
if [ "$postgres_stable_checks" -lt 3 ] ||
    ! docker exec "$postgres_probe" sh -ec \
        'test "$(cat /proc/1/comm)" = postgres' >/dev/null 2>&1 ||
    ! docker exec "$postgres_probe" pg_isready -q \
        -U rageauth_v2_probe -d rageauth_v2_probe; then
    docker inspect --format 'postgres_probe_state={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' \
        "$postgres_probe" >&2 || true
    docker logs --tail 80 "$postgres_probe" >&2 || true
    fail "hardened postgres image did not become ready within 90 seconds"
fi
[ "$(docker exec "$postgres_probe" psql -Atq -U rageauth_v2_probe -d rageauth_v2_probe -c 'SELECT 1')" = 1 ] ||
    fail "hardened postgres image failed its initialization query"
docker rm -f "$postgres_probe" >/dev/null
postgres_probe=""
scan_image postgres "$postgres_tag"
scan_image redis "$REDIS_IMAGE"
scan_image nginx "$NGINX_IMAGE"

gateway_id="$(image_id "$gateway_tag")"
backend_id="$(image_id "$backend_tag")"
frontend_id="$(image_id "$frontend_tag")"
postgres_id="$(image_id "$postgres_tag")"
source_hash="$({ cd "$SOURCE_ROOT"; find . -type f -print0 | sort -z | xargs -0 sha256sum; } | sha256sum | awk '{print $1}')"
source_commit="$(cat "$SOURCE_ROOT/.release-commit")"
printf '%s' "$source_commit" | grep -Eq '^[0-9a-f]{40}$' ||
    fail "Release source commit is invalid"
tar -cf "$RELEASE_ROOT/source.tar" -C "$SOURCE_ROOT" .
source_archive_hash="$(sha256sum "$RELEASE_ROOT/source.tar" | awk '{print $1}')"
evidence_hash="$({
    cd "$RELEASE_ROOT"
    find . -maxdepth 1 -type f \
        \( -name 'sbom-*.spdx.json' -o -name 'trivy-*.json' \) \
        -print0 | sort -z | xargs -0 sha256sum
} | sha256sum | awk '{print $1}')"
manifest="$RELEASE_ROOT/release-manifest.txt"
{
    printf 'format=rageauth-v2-isolated-release-v1\n'
    printf 'profile=single-vps-hardened-isolated\n'
    printf 'release_id=%s\n' "$RELEASE_ID"
    printf 'source_commit=%s\n' "$source_commit"
    printf 'source_tree_sha256=%s\n' "$source_hash"
    printf 'source_archive_sha256=%s\n' "$source_archive_hash"
    printf 'evidence_sha256=%s\n' "$evidence_hash"
    printf 'gateway_image=%s\n' "$gateway_id"
    printf 'backend_image=%s\n' "$backend_id"
    printf 'frontend_image=%s\n' "$frontend_id"
    printf 'postgres_base_image=%s\n' "$POSTGRES_BASE_IMAGE"
    printf 'postgres_image=%s\n' "$postgres_id"
    printf 'redis_image=%s\n' "$REDIS_IMAGE"
    printf 'nginx_image=%s\n' "$NGINX_IMAGE"
    printf 'built_at=%s\n' "$created"
} >"$manifest"
openssl pkey -in "$SIGNING_KEY" -passin "file:$SIGNING_PASSPHRASE" \
    -pubout -out "$RELEASE_ROOT/release-signing-public.pem"
openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" \
    -passin "file:$SIGNING_PASSPHRASE" -in "$manifest" \
    -out "$RELEASE_ROOT/release-manifest.sig"
openssl pkeyutl -verify -rawin -pubin \
    -inkey "$RELEASE_ROOT/release-signing-public.pem" \
    -in "$manifest" -sigfile "$RELEASE_ROOT/release-manifest.sig" >/dev/null ||
    fail "Release signature self-verification failed"

{
    printf 'V2_RC6_GATEWAY_IMAGE=%s\n' "$gateway_id"
    printf 'V2_RC6_BACKEND_IMAGE=%s\n' "$backend_id"
    printf 'V2_RC6_FRONTEND_IMAGE=%s\n' "$frontend_id"
    printf 'V2_RC6_POSTGRES_IMAGE=%s\n' "$postgres_id"
    printf 'V2_RC6_REDIS_IMAGE=%s\n' "$REDIS_IMAGE"
    printf 'V2_RC6_NGINX_IMAGE=%s\n' "$NGINX_IMAGE"
    printf 'V2_RC6_RELEASE_ROOT=%s\n' "$RELEASE_ROOT"
} >"$RELEASE_ROOT/images.env"
chmod 0400 "$RELEASE_ROOT/images.env"
(
    cd "$RELEASE_ROOT"
    find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\0' |
        sort -z | xargs -0 sha256sum >SHA256SUMS
)
chmod -R a-w "$RELEASE_ROOT"
cleanup
gateway_test=""
backend_test=""
printf 'RageAuth V2 isolated images built, tested, scanned, and signed.\n'
printf 'Release: %s\n' "$RELEASE_ROOT"
