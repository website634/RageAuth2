#!/bin/sh
set -eu
umask 077

ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated}"
COMPOSE_FILE="$ROOT/docker-compose.v2-isolated.yml"
COMPOSE_ENV="$ROOT/.env.compose"
PREFLIGHT="$ROOT/preflight-v2-isolated.sh"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
V1_COMPOSE="${V1_COMPOSE:-}"
V1_ENV="$V1_ROOT/.env"
V1_BACKEND_SERVICE="${V1_BACKEND_SERVICE:-}"
V1_WORKER_SERVICE="${V1_WORKER_SERVICE:-}"
V1_FRONTEND_SERVICE="${V1_FRONTEND_SERVICE:-}"
NGINX_CONF="$V1_ROOT/nginx/nginx.conf"
LOCATIONS_CONF="$V1_ROOT/nginx/snippets/locations.conf"
UPSTREAM_BLOCK="$ROOT/nginx-v2-isolated-upstream.conf"
LOCATION_BLOCK="$ROOT/nginx-v2-isolated-location.conf"
BACKUP_ROOT="$ROOT/backups"
ACTIVATE="${V2_RC6_ACTIVATE_PUBLIC_ROUTES:-false}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

wait_for_http_200() {
    label="$1"
    url="$2"
    host="${3:-}"
    attempts=0
    status=000
    while [ "$attempts" -lt 30 ]; do
        if [ -n "$host" ]; then
            status="$(curl --silent --show-error --max-time 5 -o /dev/null \
                -w '%{http_code}' -H "Host: $host" "$url" || true)"
        else
            status="$(curl --silent --show-error --max-time 5 -o /dev/null \
                -w '%{http_code}' "$url" || true)"
        fi
        [ "$status" = 200 ] && return 0
        attempts=$((attempts + 1))
        sleep 1
    done
    fail "$label did not become ready (last HTTP status: $status)"
}

replace_bind_mount_content() {
    source="$1"
    target="$2"
    [ -f "$source" ] && [ ! -L "$source" ] &&
        [ -f "$target" ] && [ ! -L "$target" ] || return 1
    before="$(stat -c '%d:%i' "$target")"
    dd if="$source" of="$target" conv=fsync status=none || return 1
    after="$(stat -c '%d:%i' "$target")"
    [ "$before" = "$after" ]
}

combine_nginx_template() {
    template="$1"
    locations="$2"
    output="$3"
    awk -v locations="$locations" '
        /^[[:space:]]*include \/etc\/nginx\/snippets\/locations\.conf;[[:space:]]*$/ {
            while ((getline line < locations) > 0) print line
            close(locations)
            inserted++
            next
        }
        { print }
        END { if (inserted < 1) exit 62 }
    ' "$template" >"$output"
}

render_live_nginx_config() {
    template="$1"
    locations="$2"
    container="$3"
    combined="$(mktemp)"
    if ! combine_nginx_template "$template" "$locations" "$combined"; then
        rm -f "$combined"
        return 1
    fi
    work="/tmp/rageauth-v2-nginx-$$"
    if ! docker exec -i -e RAGEAUTH_V2_NGINX_WORK="$work" "$container" sh -ec '
        work="$RAGEAUTH_V2_NGINX_WORK"
        case "$work" in /tmp/rageauth-v2-nginx-[0-9]*) ;; *) exit 71 ;; esac
        cleanup() { rm -rf "$work"; }
        trap cleanup EXIT HUP INT TERM
        rm -rf "$work"
        mkdir -p "$work/templates" "$work/output"
        cat >"$work/templates/default.conf.template"
        NGINX_ENVSUBST_TEMPLATE_DIR="$work/templates" \
        NGINX_ENVSUBST_OUTPUT_DIR="$work/output" \
            /docker-entrypoint.d/20-envsubst-on-templates.sh >/dev/null
        sed "s@include /etc/nginx/conf.d/\\*.conf;@include $work/output/default.conf;@" \
            /etc/nginx/nginx.conf >"$work/nginx.conf"
        grep -Fq "include $work/output/default.conf;" "$work/nginx.conf"
        nginx -t -c "$work/nginx.conf" >/dev/null
        cat "$work/output/default.conf" >/etc/nginx/conf.d/default.conf
    ' <"$combined"; then
        rm -f "$combined"
        return 1
    fi
    rm -f "$combined"
}

compose() {
    docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" "$@"
}

v1_container() {
    docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q "$1"
}

resolve_v1_layout() {
    if [ -z "$V1_COMPOSE" ]; then
        if [ -f "$V1_ROOT/docker-compose.yaml" ] && [ ! -L "$V1_ROOT/docker-compose.yaml" ]; then
            V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
        elif [ -f "$V1_ROOT/docker-compose.yml" ] && [ ! -L "$V1_ROOT/docker-compose.yml" ]; then
            V1_COMPOSE="$V1_ROOT/docker-compose.yml"
        else
            fail "V1 Compose file could not be resolved"
        fi
    fi
    if [ -z "$V1_BACKEND_SERVICE" ]; then
        if docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" config --services | grep -qx authgate-backend; then
            V1_BACKEND_SERVICE=authgate-backend
        elif docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" config --services | grep -qx backend; then
            V1_BACKEND_SERVICE=backend
        else
            fail "V1 backend service could not be resolved"
        fi
    fi
    if [ -z "$V1_WORKER_SERVICE" ]; then
        if docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" config --services | grep -qx authgate-background-worker; then
            V1_WORKER_SERVICE=authgate-background-worker
        elif docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" config --services | grep -qx background-worker; then
            V1_WORKER_SERVICE=background-worker
        elif docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" config --services | grep -qx worker; then
            V1_WORKER_SERVICE=worker
        else
            fail "V1 worker service could not be resolved"
        fi
    fi
    if [ -z "$V1_FRONTEND_SERVICE" ]; then
        if docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" config --services | grep -qx authgate-frontend; then
            V1_FRONTEND_SERVICE=authgate-frontend
        elif docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" config --services | grep -qx frontend; then
            V1_FRONTEND_SERVICE=frontend
        else
            fail "V1 frontend service could not be resolved"
        fi
    fi
}

snapshot_v1() {
    target="$1"
    : >"$target"
    for mapping in \
        "backend:$V1_BACKEND_SERVICE" \
        "worker:$V1_WORKER_SERVICE" \
        "frontend:$V1_FRONTEND_SERVICE" \
        "default_gateway:secure-loader-gateway" \
        "cod_gateway:cod-secure-loader-gateway" \
        "nginx:nginx"
    do
        role="${mapping%%:*}"
        service="${mapping#*:}"
        container="$(v1_container "$service")"
        [ -n "$container" ] || fail "V1 service is missing: $service"
        printf '%s=%s\n' "$role" "$container" >>"$target"
    done
    printf 'compose_sha256=%s\n' "$(sha256sum "$V1_COMPOSE" | awk '{print $1}')" >>"$target"
    printf 'env_sha256=%s\n' "$(sha256sum "$V1_ENV" | awk '{print $1}')" >>"$target"
}

create_network() {
    name="$1"
    subnet="$2"
    internal="$3"
    if docker network inspect "$name" >/dev/null 2>&1; then
        actual_subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$name")"
        actual_internal="$(docker network inspect -f '{{.Internal}}' "$name")"
        [ "$actual_subnet" = "$subnet" ] && [ "$actual_internal" = "$internal" ] ||
            fail "Existing network differs from the reviewed topology: $name"
        return
    fi
    set -- docker network create --driver bridge --subnet "$subnet" \
        --opt com.docker.network.bridge.enable_icc=true
    [ "$internal" = true ] && set -- "$@" --internal
    "$@" "$name" >/dev/null
}

create_host_edge_network() {
    name="$1"
    subnet="$2"
    if docker network inspect "$name" >/dev/null 2>&1; then
        actual_subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$name")"
        actual_internal="$(docker network inspect -f '{{.Internal}}' "$name")"
        actual_icc="$(docker network inspect -f '{{index .Options "com.docker.network.bridge.enable_icc"}}' "$name")"
        actual_masquerade="$(docker network inspect -f '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}' "$name")"
        [ "$actual_subnet" = "$subnet" ] && [ "$actual_internal" = false ] && \
            [ "$actual_icc" = false ] && [ "$actual_masquerade" = false ] ||
            fail "Existing host-edge network differs from the reviewed topology: $name"
        return
    fi
    docker network create --driver bridge --subnet "$subnet" \
        --opt com.docker.network.bridge.enable_icc=false \
        --opt com.docker.network.bridge.enable_ip_masquerade=false \
        "$name" >/dev/null
}

wait_container() {
    service="$1"
    expected="$2"
    attempts=0
    while [ "$attempts" -lt 60 ]; do
        container="$(compose ps -aq "$service")"
        if [ -n "$container" ]; then
            state="$(docker inspect -f '{{.State.Status}}' "$container")"
            health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$container")"
            case "$expected" in
                completed)
                    [ "$state" = exited ] &&
                        [ "$(docker inspect -f '{{.State.ExitCode}}' "$container")" -eq 0 ] && return
                    ;;
                healthy)
                    [ "$state" = running ] && [ "$health" = healthy ] && return
                    ;;
            esac
        fi
        attempts=$((attempts + 1))
        sleep 5
    done
    compose ps >&2 || true
    compose logs --tail 80 "$service" >&2 || true
    fail "V2 service did not reach $expected state: $service"
}

strip_v2_block() {
    kind="$1"
    source="$2"
    awk -v kind="$kind" '
        $0 ~ "^# BEGIN RAGEAUTH V2 .* " kind "$" {
            if (inside) exit 41
            inside = 1
            found++
            next
        }
        $0 ~ "^# END RAGEAUTH V2 .* " kind "$" {
            if (!inside) exit 42
            inside = 0
            next
        }
        !inside { print }
        END {
            if (inside || found > 1) exit 43
        }
    ' "$source"
}

render_nginx() {
    base_nginx="$1"
    base_locations="$2"
    output_nginx="$3"
    output_locations="$4"
    awk -v block="$UPSTREAM_BLOCK" '
        /^map \$HTTPS_ENABLED \$https_redirect/ && !inserted {
            while ((getline line < block) > 0) print line
            close(block)
            inserted = 1
        }
        { print }
        END { if (!inserted) exit 51 }
    ' "$base_nginx" >"$output_nginx" || fail "Could not insert the V2 upstreams"
    awk -v block="$LOCATION_BLOCK" '
        /^location \/ \{/ && !inserted {
            while ((getline line < block) > 0) print line
            close(block)
            inserted = 1
        }
        { print }
        END { if (!inserted) exit 52 }
    ' "$base_locations" >"$output_locations" || fail "Could not insert the V2 routes"
}

assert_control_plane_identity() {
    postgres="$(compose ps -q postgres-v2)"
    result="$(docker exec "$postgres" psql -v ON_ERROR_STOP=1 -U rageauth_v2 -d rageauth_v2 -Atc \
        "SELECT (SELECT count(*) FROM admin), (SELECT count(*) FROM application), (SELECT count(*) FROM application WHERE id = '$(cat "$ROOT/identity/application-id")');")"
    printf '%s' "$result" | grep -Eq '^[0-9]+\|[0-9]+\|[0-9]+$' ||
        fail "V2 control-plane identity query returned an invalid result"
    admin_count="${result%%|*}"
    remainder="${result#*|}"
    application_count="${remainder%%|*}"
    primary_count="${remainder#*|}"
    [ "$admin_count" -eq 1 ] && [ "$application_count" -ge 1 ] &&
        [ "$primary_count" -eq 1 ] ||
        fail "V2 control-plane identity check failed: $result"
    expected="$(cat "$ROOT/identity/application-id")"
    actual="$(docker exec "$postgres" psql -v ON_ERROR_STOP=1 -U rageauth_v2 -d rageauth_v2 -Atc \
        "SELECT id FROM application WHERE id = '$expected';")"
    [ "$actual" = "$expected" ] || fail "V2 bootstrap application identity differs"
}

assert_admin_login() {
    response="$(mktemp /run/rageauth-v2-login.XXXXXX)"
    auth_header="$(mktemp /run/rageauth-v2-auth-header.XXXXXX)"
    backend="$(compose ps -q backend-v2)"
    [ -n "$backend" ] || fail "V2 backend container is missing"
    admin_username="$(awk -F= '/^ADMIN_USERNAME=/{print substr($0, index($0, "=") + 1); exit}' "$ROOT/config/backend.env")"
    [ -n "$admin_username" ] || fail "V2 administrator username is missing"
    ADMIN_PROBE_TOKEN="$(docker exec "$backend" python -c '
from datetime import timedelta

from authgate.config import ADMIN_USERNAME, ENVIRONMENT, V2_CONTROL_PLANE_ENABLED
from authgate.entrypoints.fastapi.api.ui_admin.dependencies.auth import create_access_token

if ENVIRONMENT != "production" or not V2_CONTROL_PLANE_ENABLED:
    raise SystemExit("deployment probe tokens require the production V2 control plane")
print(create_access_token({"sub": ADMIN_USERNAME}, timedelta(seconds=60)))
')" || fail "Could not issue the ephemeral V2 administrator probe token"
    printf '%s' "$ADMIN_PROBE_TOKEN" | grep -Eq '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$' ||
        fail "The ephemeral V2 administrator probe token is malformed"
    printf 'Authorization: Bearer %s\n' "$ADMIN_PROBE_TOKEN" >"$auth_header"
    status="$(curl --silent --show-error --max-time 15 -o "$response" -w '%{http_code}' \
        -H 'Host: api.ragebyte.xyz' \
        -H "@$auth_header" \
        http://10.66.0.3:8080/v2-control-api/ui/admin/auth/users/me/ || true)"
    if [ "$status" != 200 ] || ! grep -Fq "\"username\":\"$admin_username\"" "$response"; then
        rm -f "$auth_header" "$response"
        fail "V2 administrator token validation flow failed"
    fi
    status="$(curl --silent --show-error --max-time 15 -o "$response" -w '%{http_code}' \
        -H 'Host: api.ragebyte.xyz' \
        --data-urlencode 'username=deployment-probe-invalid' \
        --data-urlencode 'password=deployment-probe-invalid' \
        http://10.66.0.3:8080/v2-control-api/ui/admin/auth/token || true)"
    rm -f "$auth_header" "$response"
    [ "$status" = 401 ] || fail "V2 administrator credential rejection flow failed closed"
}

assert_portal_session() {
    frontend="$(compose ps -q frontend-v2)"
    [ -n "$frontend" ] || fail "V2 portal container is missing"
    admin_username="$(awk -F= '/^ADMIN_USERNAME=/{print substr($0, index($0, "=") + 1); exit}' "$ROOT/config/backend.env")"
    [ -n "$admin_username" ] || fail "V2 administrator username is missing"
    [ -n "${ADMIN_PROBE_TOKEN:-}" ] || fail "V2 administrator probe token is missing"
    if ! docker exec -i \
        -e V2_PORTAL_PROBE_USERNAME="$admin_username" \
        "$frontend" node -e '
const { readFileSync } = require("node:fs");
const {
  createCipheriv,
  hkdfSync,
  randomBytes,
  randomUUID
} = require("node:crypto");
const chunks = [];
process.stdin.on("data", chunk => chunks.push(chunk));
process.stdin.on("end", async () => {
  try {
    const accessToken = Buffer.concat(chunks).toString("utf8").trim();
    const username = process.env.V2_PORTAL_PROBE_USERNAME;
    const secretFile = process.env.AUTH_SECRET_FILE;
    if (!accessToken || !username || !secretFile) throw new Error("missing_probe_material");
    const secret = readFileSync(secretFile, "utf8").trim();
    if (secret.length < 32) throw new Error("invalid_auth_secret");
    const base = "http://127.0.0.1:3000/v2-admin";
    const sessionCookieName = "__Secure-rageauth-v2.session-token";
    const common = {
      host: "api.ragebyte.xyz",
      origin: "https://api.ragebyte.xyz",
      referer: "https://api.ragebyte.xyz/v2-admin/auth/login",
      "x-forwarded-host": "api.ragebyte.xyz",
      "x-forwarded-proto": "https"
    };
    const getSetCookies = response => typeof response.headers.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : [response.headers.get("set-cookie")].filter(Boolean);
    const cookiePairs = (cookies, prefix) => cookies
      .filter(cookie => cookie.startsWith(prefix))
      .map(cookie => cookie.split(";", 1)[0]);
    const csrfResponse = await fetch(`${base}/api/auth/csrf`, {
      redirect: "manual",
      headers: common
    });
    if (csrfResponse.status !== 200) throw new Error("csrf_status");
    const csrfBody = await csrfResponse.json();
    if (typeof csrfBody.csrfToken !== "string" || !csrfBody.csrfToken) throw new Error("csrf_body");
    const csrfPairs = cookiePairs(getSetCookies(csrfResponse), "__Secure-rageauth-v2.csrf-token=");
    if (csrfPairs.length !== 1) throw new Error("csrf_cookie");
    const protectedHeader = Buffer.from(
      JSON.stringify({ alg: "dir", enc: "A256GCM" })
    ).toString("base64url");
    const encryptionKey = Buffer.from(hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.alloc(0),
      Buffer.from("NextAuth.js Generated Encryption Key", "utf8"),
      32
    ));
    const issuedAt = Math.floor(Date.now() / 1000);
    const plaintext = Buffer.from(JSON.stringify({
      sub: username,
      username,
      accessToken,
      tokenType: "bearer",
      accessTokenExpires: Date.now() + 60000,
      iat: issuedAt,
      exp: issuedAt + 60,
      jti: randomUUID()
    }));
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", encryptionKey, iv);
    cipher.setAAD(Buffer.from(protectedHeader, "ascii"));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const encryptedSession = [
      protectedHeader,
      "",
      iv.toString("base64url"),
      ciphertext.toString("base64url"),
      cipher.getAuthTag().toString("base64url")
    ].join(".");
    const sessionCookie = `${sessionCookieName}=${encryptedSession}`;
    const sessionResponse = await fetch(`${base}/api/auth/session`, {
      headers: {
        ...common,
        cookie: sessionCookie
      }
    });
    if (sessionResponse.status !== 200) throw new Error("session_status");
    const sessionBody = await sessionResponse.json();
    if (sessionBody?.user?.username !== username || sessionBody?.accessToken !== accessToken) {
      throw new Error("session_body");
    }
    const sessionCookies = getSetCookies(sessionResponse)
      .filter(cookie => cookie.startsWith(sessionCookieName));
    for (const cookie of sessionCookies) {
      if (!/;\s*Path=\/v2-admin(?:;|$)/i.test(cookie) ||
          !/;\s*HttpOnly(?:;|$)/i.test(cookie) ||
          !/;\s*Secure(?:;|$)/i.test(cookie) ||
          !/;\s*SameSite=Lax(?:;|$)/i.test(cookie)) {
        throw new Error("session_cookie_policy");
      }
    }
    const protectedResponse = await fetch(`${base}/application-login/select`, {
      redirect: "manual",
      headers: {
        ...common,
        cookie: sessionCookie
      }
    });
    if (protectedResponse.status !== 200) throw new Error("protected_route");
    const docsResponse = await fetch(`${base}/documentation/features/licenses`, {
      redirect: "manual",
      headers: common
    });
    const docsBody = await docsResponse.text();
    if (docsResponse.status !== 200 ||
        !docsBody.includes("<title>Licenses</title>") ||
        !docsBody.includes("/v2-admin/documentation-static/")) {
      throw new Error("documentation_route");
    }
    const monitoringConfigResponse = await fetch(
      "http://portal-edge:8080/v2-control-api/ui/admin/monitoring/webhook",
      {
        headers: {
          ...common,
          authorization: `Bearer ${accessToken}`
        }
      }
    );
    const monitoring_config_status = monitoringConfigResponse.status;
    const monitoringConfigBody = await monitoringConfigResponse.text();
    if (monitoring_config_status !== 200 ||
        monitoringConfigBody.includes("discord.com/api/webhooks/")) {
      throw new Error("monitoring_config_status");
    }
  } catch {
    process.exitCode = 1;
  }
});
' <<EOF
$ADMIN_PROBE_TOKEN
EOF
    then
        fail "V2 portal authenticated-session contract failed"
    fi
    ADMIN_PROBE_TOKEN=''
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk cat cmp cp curl date dd docker grep id install mktemp mv rm sha256sum sleep stat; do
    require_command "$command"
done
case "$ACTIVATE" in true|false) ;; *) fail "V2_RC6_ACTIVATE_PUBLIC_ROUTES must be true or false" ;; esac
resolve_v1_layout
for file in "$COMPOSE_FILE" "$COMPOSE_ENV" "$PREFLIGHT" "$UPSTREAM_BLOCK" "$LOCATION_BLOCK"; do
    [ -f "$file" ] && [ ! -L "$file" ] || fail "Required deployment file is missing: $file"
done
[ -x "$PREFLIGHT" ] || fail "V2 isolated preflight is not executable"
"$PREFLIGHT"

create_network rageauth-v2-isolated-public 10.66.0.0/28 true
create_network rageauth-v2-isolated-control 10.66.1.0/28 true
create_network rageauth-v2-isolated-data 10.66.2.0/28 true
create_network rageauth-v2-isolated-gateway-core 10.66.3.0/28 true
create_network rageauth-v2-isolated-trust 10.66.4.0/28 true
create_network rageauth-v2-isolated-admin 10.66.5.0/28 true
create_network rageauth-v2-isolated-upstream 10.66.6.0/28 true
create_network rageauth-v2-isolated-egress 10.66.7.0/28 false
create_network rageauth-v2-isolated-runtime-data 10.66.8.0/28 true
create_network rageauth-v2-cod-public 10.67.0.0/28 true
create_host_edge_network rageauth-v2-isolated-host-edge 10.66.9.0/28

compose up -d --no-build --pull never
compose up -d --no-deps --no-build --pull never --force-recreate \
    portal-edge public-edge core-bridge admin-bridge
wait_container migrate-v2 completed
wait_container bootstrap-v2 completed
for service in postgres-v2 redis-runtime-v2 redis-control-v2 backend-v2 worker-v2 frontend-v2 portal-edge public-edge core-bridge admin-bridge signer-v2 audit-v2 core-adapter-a core-adapter-b gateway-a gateway-b; do
    wait_container "$service" healthy
done
if [ ! -e "$ROOT/.fresh-database-verified" ]; then
    assert_control_plane_identity
    install -o root -g root -m 0444 /dev/null "$ROOT/.fresh-database-verified"
fi
curl --fail --silent --show-error --max-time 10 \
    -H 'Host: api.ragebyte.xyz' http://10.66.0.3:8080/health >/dev/null ||
    fail "V2 portal edge health failed"
curl --fail --silent --show-error --max-time 15 \
    -H 'Host: api.ragebyte.xyz' http://10.66.0.3:8080/v2-admin/auth/login >/dev/null ||
    fail "V2 portal login page failed"
portal_root_headers="$(
    curl --silent --show-error --max-time 15 \
        -D - -o /dev/null -H 'Host: api.ragebyte.xyz' \
        http://10.66.0.3:8080/v2-admin
)" || fail "V2 portal canonical-root probe failed"
portal_root_status="$(printf '%s\n' "$portal_root_headers" | awk 'NR == 1 {sub(/\r$/, ""); print $2}')"
portal_root_location="$(printf '%s\n' "$portal_root_headers" | awk 'BEGIN {IGNORECASE=1} /^location:/ {sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit}')"
[ "$portal_root_status" = 307 ] &&
    [ "$portal_root_location" = '/v2-admin/app/admin/v2/overview' ] ||
    fail "V2 portal canonical-root redirect is invalid"
portal_slash_headers="$(
    curl --silent --show-error --max-time 15 \
        -D - -o /dev/null -H 'Host: api.ragebyte.xyz' \
        http://10.66.0.3:8080/v2-admin/
)" || fail "V2 portal trailing-slash probe failed"
portal_slash_status="$(printf '%s\n' "$portal_slash_headers" | awk 'NR == 1 {sub(/\r$/, ""); print $2}')"
portal_slash_location="$(printf '%s\n' "$portal_slash_headers" | awk 'BEGIN {IGNORECASE=1} /^location:/ {sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit}')"
[ "$portal_slash_status" = 308 ] &&
    [ "$portal_slash_location" = '/v2-admin' ] ||
    fail "V2 portal trailing-slash redirect is invalid"
portal_redirect_headers="$(
    curl --silent --show-error --max-time 15 \
        -D - -o /dev/null -H 'Host: api.ragebyte.xyz' \
        http://10.66.0.3:8080/v2-admin/app/admin/v2/overview
)" || fail "V2 portal protected-route probe failed"
portal_redirect_status="$(printf '%s\n' "$portal_redirect_headers" | awk 'NR == 1 {sub(/\r$/, ""); print $2}')"
portal_redirect_location="$(printf '%s\n' "$portal_redirect_headers" | awk 'BEGIN {IGNORECASE=1} /^location:/ {sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit}')"
[ "$portal_redirect_status" = 307 ] &&
    [ "$portal_redirect_location" = '/v2-admin/auth/login?callbackUrl=%2Fv2-admin%2Fapp%2Fadmin%2Fv2%2Foverview' ] ||
    fail "V2 portal protected-route redirect is invalid"
assert_admin_login
assert_portal_session
curl --fail --silent --show-error --max-time 15 \
    --cacert "$ROOT/v2-public-edge-ca.pem" \
    https://91.208.206.112:8444/v2-loader-gateway/health/ready >/dev/null ||
    fail "V2 direct SDK edge health failed"

if [ "$ACTIVATE" = false ]; then
    printf 'RageAuth V2 isolated stack is healthy in parallel. Public routes were not changed.\n'
    exit 0
fi

timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
backup="$BACKUP_ROOT/nginx-$timestamp"
install -d -o root -g root -m 0700 "$backup"
cp -p "$NGINX_CONF" "$backup/nginx.conf"
cp -p "$LOCATIONS_CONF" "$backup/locations.conf"
snapshot_v1 "$backup/v1-before.txt"
nginx_container="$(v1_container nginx)"
base_nginx="$(mktemp)"
base_locations="$(mktemp)"
new_nginx="$(mktemp)"
new_locations="$(mktemp)"
strip_v2_block UPSTREAM "$NGINX_CONF" >"$base_nginx" || fail "Existing V2 upstream markers are invalid"
strip_v2_block LOCATION "$LOCATIONS_CONF" >"$base_locations" || fail "Existing V2 route markers are invalid"
render_nginx "$base_nginx" "$base_locations" "$new_nginx" "$new_locations"

connected=0
modified=0
rollback_on_failure() {
    status="$1"
    trap - EXIT HUP INT TERM
    if [ "$status" -ne 0 ]; then
        if [ "$modified" -eq 1 ]; then
            restore_ok=1
            replace_bind_mount_content "$backup/nginx.conf" "$NGINX_CONF" || restore_ok=0
            replace_bind_mount_content "$backup/locations.conf" "$LOCATIONS_CONF" || restore_ok=0
            if [ "$restore_ok" -eq 1 ]; then
                render_live_nginx_config "$backup/nginx.conf" \
                    "$backup/locations.conf" "$nginx_container" || restore_ok=0
                docker exec "$nginx_container" nginx -t >/dev/null 2>&1 || restore_ok=0
                docker exec "$nginx_container" nginx -s reload >/dev/null 2>&1 || restore_ok=0
            fi
            [ "$restore_ok" -eq 1 ] ||
                printf 'V1 Nginx rollback requires operator attention.\n' >&2
        fi
        if [ "$connected" -eq 1 ]; then
            docker network disconnect rageauth-v2-isolated-public "$nginx_container" >/dev/null 2>&1 || true
        fi
        printf 'V2 route activation failed; the prior V1/V2 Nginx configuration was restored.\n' >&2
    fi
    rm -f "$base_nginx" "$base_locations" "$new_nginx" "$new_locations"
    exit "$status"
}
trap 'rollback_on_failure $?' EXIT
trap 'exit 130' HUP INT TERM

if ! docker inspect -f '{{json .NetworkSettings.Networks}}' "$nginx_container" |
    grep -q 'rageauth-v2-isolated-public'; then
    docker network connect --ip 10.66.0.2 rageauth-v2-isolated-public "$nginx_container"
    connected=1
fi
modified=1
replace_bind_mount_content "$new_nginx" "$NGINX_CONF" ||
    fail "Could not update the bind-mounted V1 Nginx template"
replace_bind_mount_content "$new_locations" "$LOCATIONS_CONF" ||
    fail "Could not update the bind-mounted V1 Nginx locations"
render_live_nginx_config "$new_nginx" "$new_locations" "$nginx_container" ||
    fail "Could not render the live V1 Nginx configuration"
docker exec "$nginx_container" nginx -t
docker exec "$nginx_container" nginx -s reload

wait_for_http_200 "V2 origin admin route" \
    http://127.0.0.1/v2-admin/auth/login api.ragebyte.xyz
wait_for_http_200 "V2 origin loader route" \
    http://127.0.0.1/v2-loader-gateway/health api.ragebyte.xyz
wait_for_http_200 "V1 backend route" https://api.ragebyte.xyz/api/health
wait_for_http_200 "V1 Ragebyte loader route" https://api.ragebyte.xyz/loader-gateway/health
wait_for_http_200 "V1 COD loader route" https://api.ragebyte.xyz/cod-loader-gateway/health
wait_for_http_200 "V2 loader route" https://api.ragebyte.xyz/v2-loader-gateway/health
wait_for_http_200 "V2 admin route" https://api.ragebyte.xyz/v2-admin/auth/login
snapshot_v1 "$backup/v1-after.txt"
cmp -s "$backup/v1-before.txt" "$backup/v1-after.txt" || fail "A V1 identity or immutable configuration changed"
strip_v2_block UPSTREAM "$NGINX_CONF" | cmp -s - "$base_nginx" || fail "Non-V2 Nginx upstream content changed"
strip_v2_block LOCATION "$LOCATIONS_CONF" | cmp -s - "$base_locations" || fail "Non-V2 Nginx route content changed"

modified=0
connected=0
trap - EXIT HUP INT TERM
rm -f "$base_nginx" "$base_locations" "$new_nginx" "$new_locations"
printf 'RageAuth V2 isolated production and admin portal are live beside unchanged V1.\n'
printf 'Rollback snapshot: %s\n' "$backup"
