#!/bin/sh
set -eu

STAGING_ROOT="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
ALLOWED_CIDR="${1:-213.78.31.49/32}"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
V1_ENV="$V1_ROOT/.env"
V2_GATEWAY="rageauth-v2-staging-gateway"
V2_REDIS="rageauth-v2-staging-redis"

# Prevent optional V1 Discord variables from producing Compose interpolation
# warnings during read-only service discovery.
export DISCORD_APPLICATION_ID="${DISCORD_APPLICATION_ID:-}"
export DISCORD_GUILD_ID="${DISCORD_GUILD_ID:-}"
export DISCORD_BOT_TOKEN="${DISCORD_BOT_TOKEN:-}"
export DISCORD_BOT_SERVICE_TOKEN="${DISCORD_BOT_SERVICE_TOKEN:-}"
export DISCORD_BOT_SIGNING_KEY="${DISCORD_BOT_SIGNING_KEY:-}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

container_state() {
    docker inspect \
        --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        "$1"
}

check_http_200() {
    label="$1"
    url="$2"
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
    [ "$code" = "200" ] || fail "$label returned HTTP $code"
    printf '%s|HTTP %s\n' "$label" "$code"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -f "$V1_COMPOSE" ] || fail "Missing V1 Compose file"
[ -f "$V1_ENV" ] || fail "Missing V1 environment file"

printf '[container_health]\n'
for container in "$V2_GATEWAY" "$V2_REDIS"; do
    state="$(container_state "$container")"
    [ "$state" = "healthy" ] || fail "$container is $state"
    printf '%s|%s\n' "$container" "$state"
done

printf '\n[v1_container_regression]\n'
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
    state="$(container_state "$container")"
    [ "$state" = "healthy" ] || [ "$state" = "running" ] ||
        fail "V1 service $service is $state"
    printf '%s|%s\n' "$service" "$state"
done

printf '\n[container_isolation]\n'
for container in "$V2_GATEWAY" "$V2_REDIS"; do
    ports="$(docker port "$container" 2>/dev/null || true)"
    [ -z "$ports" ] || fail "$container unexpectedly publishes host ports"
    printf '%s|host_ports=none\n' "$container"
done
[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$V2_GATEWAY")" = "true" ] ||
    fail "V2 gateway root filesystem is not read-only"
[ "$(docker inspect --format '{{json .HostConfig.CapDrop}}' "$V2_GATEWAY")" = '["ALL"]' ] ||
    fail "V2 gateway does not drop all Linux capabilities"
docker inspect --format '{{json .HostConfig.SecurityOpt}}' "$V2_GATEWAY" |
    grep -Fq 'no-new-privileges:true' ||
    fail "V2 gateway is missing no-new-privileges"
[ "$(docker network inspect --format '{{.Internal}}' rageauth-v2-staging-internal)" = "true" ] ||
    fail "V2 Redis network is not internal"
redis_networks="$(
    docker inspect \
        --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{"\n"}}{{end}}' \
        "$V2_REDIS"
)"
[ "$redis_networks" = "rageauth-v2-staging-internal" ] ||
    fail "V2 Redis is attached to an unexpected network"
printf 'gateway|read_only=yes|cap_drop=ALL|no_new_privileges=yes\n'
printf 'redis|network=internal-only\n'

printf '\n[secret_permissions]\n'
[ "$(stat -c %a "$STAGING_ROOT/secrets/gateway.env")" = "600" ] ||
    fail "gateway.env is not mode 0600"
[ "$(stat -c %U:%G "$STAGING_ROOT/secrets/gateway.env")" = "root:root" ] ||
    fail "gateway.env is not owned by root"
[ "$(stat -c %a "$STAGING_ROOT/.env.compose")" = "600" ] ||
    fail ".env.compose is not mode 0600"
[ "$(stat -c %U:%G "$STAGING_ROOT/.env.compose")" = "root:root" ] ||
    fail ".env.compose is not owned by root"
[ "$(stat -c %a "$STAGING_ROOT/public-sdk-config.env")" = "644" ] ||
    fail "public-sdk-config.env is not mode 0644"
if grep -Eiq '(^|_)(SECRET|PRIVATE|PASSWORD|ADMIN)(_|=)' \
    "$STAGING_ROOT/public-sdk-config.env"; then
    fail "Public SDK config contains a secret-looking field"
fi
printf 'gateway.env|mode=600|owner=root:root\n'
printf '.env.compose|mode=600|owner=root:root\n'
printf 'public-sdk-config.env|mode=644|secret_fields=none\n'

printf '\n[nginx_route_integrity]\n'
upstream_count="$(
    grep -c '^# BEGIN RAGEAUTH V2 STAGING UPSTREAM$' \
        "$V1_ROOT/nginx/nginx.conf"
)"
location_count="$(
    grep -c '^# BEGIN RAGEAUTH V2 STAGING LOCATION$' \
        "$V1_ROOT/nginx/snippets/locations.conf"
)"
[ "$upstream_count" -eq 1 ] ||
    fail "V2 upstream marker count is $upstream_count"
[ "$location_count" -eq 1 ] ||
    fail "V2 location marker count is $location_count"
location_block="$(
    sed -n \
        '/^# BEGIN RAGEAUTH V2 STAGING LOCATION$/,/^# END RAGEAUTH V2 STAGING LOCATION$/p' \
        "$V1_ROOT/nginx/snippets/locations.conf"
)"
[ "$(printf '%s\n' "$location_block" | grep -Fxc "    allow $ALLOWED_CIDR;")" -eq 1 ] ||
    fail "V2 route allowlist does not exactly match $ALLOWED_CIDR"
[ "$(printf '%s\n' "$location_block" | grep -Fxc '    deny all;')" -eq 1 ] ||
    fail "V2 route does not contain exactly one deny-all rule"
nginx_container="$(
    docker compose \
        --env-file "$V1_ENV" \
        -f "$V1_COMPOSE" \
        ps -q nginx
)"
[ -n "$nginx_container" ] || fail "V1 nginx container is missing"
if ! nginx_output="$(docker exec "$nginx_container" nginx -t 2>&1)"; then
    printf '%s\n' "$nginx_output" >&2
    fail "nginx configuration validation failed"
fi
printf '%s\n' "$nginx_output" | tail -n 2
printf 'upstream_marker=1|location_marker=1|allow=%s|deny_all=yes\n' \
    "$ALLOWED_CIDR"

printf '\n[v2_internal_protocol]\n'
public_config="$STAGING_ROOT/public-sdk-config.env"
public_key="$(
    sed -n 's/^RAGEAUTH_V2_SIGNING_PUBLIC_KEY_B64URL=//p' "$public_config"
)"
signing_key_id="$(
    sed -n 's/^RAGEAUTH_V2_SIGNING_KEY_ID=//p' "$public_config"
)"
application_id="$(
    sed -n 's/^RAGEAUTH_V2_APPLICATION_ID=//p' "$public_config"
)"
[ -n "$public_key" ] || fail "Public SDK signing key is missing"
[ -n "$signing_key_id" ] || fail "Public SDK signing key ID is missing"
[ -n "$application_id" ] || fail "Public SDK application ID is missing"
docker exec \
    -e "V2_AUDIT_PUBLIC_KEY_B64URL=$public_key" \
    -e "V2_AUDIT_KEY_ID=$signing_key_id" \
    -e "V2_AUDIT_APPLICATION_ID=$application_id" \
    -i \
    "$V2_GATEWAY" \
    node - <<'NODE'
const crypto = require("node:crypto");

(async () => {
  for (const path of ["/health/live", "/health/ready"]) {
    const response = await fetch(`http://127.0.0.1:3000${path}`);
    console.log(`${path}|HTTP ${response.status}`);
    if (!response.ok) process.exit(1);
  }

  const response = await fetch(
    "http://127.0.0.1:3000/v2/loader/status",
    { method: "POST" }
  );
  const body = await response.json();
  if (
    response.status !== 200 ||
    body.success !== true ||
    typeof body.manifest !== "string"
  ) {
    throw new Error("Loader-status response is invalid");
  }

  const parts = body.manifest.split(".");
  if (
    parts.length !== 4 ||
    parts[0] !== "rageauth-v2" ||
    parts[1] !== process.env.V2_AUDIT_KEY_ID
  ) {
    throw new Error("Loader-status compact token framing is invalid");
  }

  const rawPublicKey = Buffer.from(
    process.env.V2_AUDIT_PUBLIC_KEY_B64URL,
    "base64url"
  );
  if (
    rawPublicKey.length !== 32 ||
    rawPublicKey.toString("base64url") !==
      process.env.V2_AUDIT_PUBLIC_KEY_B64URL
  ) {
    throw new Error("Public SDK signing key is invalid");
  }
  const signature = Buffer.from(parts[3], "base64url");
  if (
    signature.length !== 64 ||
    signature.toString("base64url") !== parts[3]
  ) {
    throw new Error("Loader-status signature encoding is invalid");
  }
  const publicKey = crypto.createPublicKey({
    key: Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      rawPublicKey
    ]),
    format: "der",
    type: "spki"
  });
  const signingInput = Buffer.from(
    `${parts[0]}\n${parts[1]}\n${parts[2]}`,
    "utf8"
  );
  if (!crypto.verify(null, signingInput, publicKey, signature)) {
    throw new Error("Loader-status Ed25519 signature is invalid");
  }

  const payloadBytes = Buffer.from(parts[2], "base64url");
  if (payloadBytes.toString("base64url") !== parts[2]) {
    throw new Error("Loader-status payload encoding is invalid");
  }
  const payload = JSON.parse(payloadBytes.toString("utf8"));
  const now = Math.floor(Date.now() / 1000);
  const validPayload =
    payload.version === 2 &&
    payload.type === "loader_status" &&
    payload.key_id === process.env.V2_AUDIT_KEY_ID &&
    payload.application_id === process.env.V2_AUDIT_APPLICATION_ID &&
    (payload.status === "online" || payload.status === "update") &&
    payload.status === body.status &&
    payload.title === body.title &&
    payload.message === body.message &&
    payload.revision === body.revision &&
    payload.updated_at === body.updated_at &&
    Number.isInteger(payload.issued_at) &&
    Number.isInteger(payload.expires_at) &&
    payload.issued_at <= now + 5 &&
    payload.expires_at > now &&
    payload.expires_at - payload.issued_at === 60;
  if (!validPayload) {
    throw new Error("Loader-status signed payload is invalid");
  }

  console.log(
    `/v2/loader/status|HTTP ${response.status}` +
    "|ed25519_signature=valid" +
    "|schema=valid" +
    `|status=${body.status || "missing"}`
  );
})().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
NODE

printf '\n[audit_persistence]\n'
sleep 1
audit_file="$STAGING_ROOT/state/audit/security-audit.log"
docker exec "$V2_GATEWAY" test -w /var/log/rageauth-v2 ||
    fail "Gateway cannot write to the audit-log mount"
[ -s "$audit_file" ] || fail "Security audit log is missing or empty"
audit_lines="$(wc -l < "$audit_file" | tr -d ' ')"
docker exec -i "$V2_GATEWAY" node - <<'NODE'
const fs = require("node:fs");
const lines = fs
  .readFileSync("/var/log/rageauth-v2/security-audit.log", "utf8")
  .split(/\r?\n/)
  .filter(Boolean);
if (lines.length === 0) process.exit(1);
JSON.parse(lines.at(-1));
console.log("last_record_json=valid");
NODE
printf 'security-audit.log|lines=%s|container_writable=yes\n' "$audit_lines"

printf '\n[v1_public_regression]\n'
check_http_200 api https://api.ragebyte.xyz/api/health
check_http_200 ragebyte_v1 https://api.ragebyte.xyz/loader-gateway/health
check_http_200 cod_v1 https://api.ragebyte.xyz/cod-loader-gateway/health

printf '\n[rollback_material]\n'
latest_backup="$(
    find "$STAGING_ROOT/backups" \
        -mindepth 1 \
        -maxdepth 1 \
        -type d \
        -name 'nginx-*' \
        -printf '%T@ %p\n' |
        sort -rn |
        head -n 1 |
        cut -d' ' -f2-
)"
[ -n "$latest_backup" ] || fail "No nginx backup was found"
[ -f "$latest_backup/nginx.conf" ] ||
    fail "Latest nginx backup is incomplete"
[ -f "$latest_backup/locations.conf" ] ||
    fail "Latest nginx backup is incomplete"
printf 'latest_nginx_backup=%s|complete=yes\n' "$latest_backup"

printf '\n[resource_impact]\n'
docker stats \
    --no-stream \
    --format '{{.Name}}|mem={{.MemUsage}}|cpu={{.CPUPerc}}' \
    "$V2_GATEWAY" \
    "$V2_REDIS"
df -h /opt |
    awk 'NR == 2 { print "disk=" $3 "/" $2 "|available=" $4 "|use=" $5 }'
du -sh "$STAGING_ROOT" |
    awk '{ print "v2_staging_disk=" $1 }'

printf '\nFINAL_AUDIT=PASS\n'
