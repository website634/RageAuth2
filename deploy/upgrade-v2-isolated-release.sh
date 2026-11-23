#!/bin/sh
set -eu
umask 077

ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated}"
RELEASE_ROOT="${V2_RC6_RELEASE_ROOT:?V2_RC6_RELEASE_ROOT is required}"
ACTIVATE="${V2_RC6_ACTIVATE_PUBLIC_ROUTES:-false}"
COMPOSE_FILE="$ROOT/docker-compose.v2-isolated.yml"
COMPOSE_ENV="$ROOT/.env.compose"
PINNED_RELEASE_KEY="$ROOT/offline/release-signing-public.pem"
V1_ROOT="${V1_ROOT:-/opt/authgate/docker}"
V1_COMPOSE="$V1_ROOT/docker-compose.yaml"
V1_ENV="$V1_ROOT/.env"
SOURCE_TEMP=""
BACKUP=""
ROLLBACK_ARMED=false
CONTROL_REDIS_RESTARTED=false

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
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

assert_regular_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail "Required regular file is missing: $1"
}

manifest_value() {
    key="$1"
    file="$2"
    [ "$(grep -c "^$key=" "$file")" -eq 1 ] ||
        fail "Release field is missing or duplicated: $key"
    awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); exit }' "$file"
}

restore_runtime() {
    for file in \
        docker-compose.v2-isolated.yml \
        isolated-portal-edge-nginx.conf \
        isolated-public-edge-nginx.conf \
        isolated-core-bridge-nginx.conf \
        isolated-admin-bridge-nginx.conf \
        nginx-v2-isolated-upstream.conf \
        nginx-v2-isolated-location.conf
    do
        install -o root -g root -m 0444 "$BACKUP/runtime/$file" "$ROOT/$file"
    done
    for file in \
        provision-v2-isolated.sh \
        preflight-v2-isolated.sh \
        deploy-v2-isolated.sh \
        rollback-v2-isolated.sh \
        upgrade-v2-isolated-release.sh
    do
        install -o root -g root -m 0500 "$BACKUP/runtime/$file" "$ROOT/$file"
    done
    install -o root -g root -m 0400 "$BACKUP/runtime/env.compose" "$COMPOSE_ENV"
    install -o root -g root -m 0444 "$BACKUP/runtime/selected-release-id" \
        "$ROOT/.selected-release-id"
    replace_bind_mount_content "$BACKUP/v1/nginx.conf" \
        "$V1_ROOT/nginx/nginx.conf" || fail "Could not restore the V1 Nginx template"
    replace_bind_mount_content "$BACKUP/v1/locations.conf" \
        "$V1_ROOT/nginx/snippets/locations.conf" ||
        fail "Could not restore the V1 Nginx locations"

    cp -p "$BACKUP/migration/backend.env" "$ROOT/config/backend.env"
    cp -p "$BACKUP/migration/control-users.acl" \
        "$ROOT/redis/control/config/users.acl"
    restore_optional_file monitoring-redis "$ROOT/offline/monitoring-redis"
    restore_optional_file monitoring-config-encryption \
        "$ROOT/offline/monitoring-config-encryption"
    restore_optional_file log-monitor-config-redis-url \
        "$ROOT/secrets/control/log-monitor-config-redis-url"
    restore_optional_file log-monitor-config-encryption-key-b64 \
        "$ROOT/secrets/control/log-monitor-config-encryption-key-b64"
    restore_optional_file additional-applications \
        "$ROOT/storage/additional-applications.json"
}

restore_optional_file() {
    name="$1"
    target="$2"
    if [ -f "$BACKUP/migration/$name.present" ]; then
        cp -p "$BACKUP/migration/$name" "$target"
    else
        rm -f "$target"
    fi
}

backup_optional_file() {
    name="$1"
    source="$2"
    [ ! -L "$source" ] || fail "Runtime migration target is a symbolic link: $source"
    if [ -e "$source" ]; then
        assert_regular_file "$source"
        cp -p "$source" "$BACKUP/migration/$name"
        : >"$BACKUP/migration/$name.present"
    fi
}

ensure_hex_secret() {
    path="$1"
    bytes="$2"
    if [ ! -e "$path" ]; then
        temporary="$path.tmp.$$"
        openssl rand -hex "$bytes" | tr -d '\n' >"$temporary"
        chown root:root "$temporary"
        chmod 0400 "$temporary"
        mv "$temporary" "$path"
    fi
    assert_regular_file "$path"
    characters=$((bytes * 2))
    [ "$(wc -c <"$path" | tr -d ' ')" -eq "$characters" ] &&
        grep -Eq "^[0-9a-f]{$characters}$" "$path" ||
        fail "Runtime migration hexadecimal secret is invalid: $path"
    chown root:root "$path"
    chmod 0400 "$path"
}

ensure_b64_secret() {
    path="$1"
    bytes="$2"
    if [ ! -e "$path" ]; then
        temporary="$path.tmp.$$"
        openssl rand -base64 "$bytes" | tr -d '\n' >"$temporary"
        chown root:root "$temporary"
        chmod 0400 "$temporary"
        mv "$temporary" "$path"
    fi
    assert_regular_file "$path"
    decoded="$(mktemp /run/rageauth-v2-upgrade-secret.XXXXXX)"
    if ! openssl base64 -A -d -in "$path" -out "$decoded" 2>/dev/null; then
        rm -f "$decoded"
        fail "Runtime migration Base64 secret is invalid: $path"
    fi
    [ "$(wc -c <"$decoded" | tr -d ' ')" -eq "$bytes" ] || {
        rm -f "$decoded"
        fail "Runtime migration Base64 secret has the wrong length: $path"
    }
    rm -f "$decoded"
    chown root:root "$path"
    chmod 0400 "$path"
}

install_secret_copy() {
    source="$1"
    target="$2"
    temporary="$target.tmp.$$"
    [ ! -L "$target" ] || fail "Runtime migration target is a symbolic link: $target"
    cp --no-dereference "$source" "$temporary"
    chown 10001:10001 "$temporary"
    chmod 0400 "$temporary"
    mv "$temporary" "$target"
}

apply_monitoring_runtime_migration() {
    backend_env="$ROOT/config/backend.env"
    control_acl="$ROOT/redis/control/config/users.acl"
    assert_regular_file "$backend_env"
    assert_regular_file "$control_acl"

    ensure_hex_secret "$ROOT/offline/monitoring-redis" 48
    ensure_b64_secret "$ROOT/offline/monitoring-config-encryption" 32
    install_secret_copy "$ROOT/offline/monitoring-config-encryption" \
        "$ROOT/secrets/control/log-monitor-config-encryption-key-b64"

    monitoring_password="$(cat "$ROOT/offline/monitoring-redis")"
    monitoring_url="rediss://monitoring:$monitoring_password@redis-control-v2:6379/10?ssl_cert_reqs=required&ssl_ca_certs=/run/rageauth-v2-control-secrets/internal-ca.pem"
    temporary="$ROOT/secrets/control/log-monitor-config-redis-url.tmp.$$"
    printf '%s' "$monitoring_url" >"$temporary"
    chown 10001:10001 "$temporary"
    chmod 0400 "$temporary"
    mv "$temporary" "$ROOT/secrets/control/log-monitor-config-redis-url"
    unset monitoring_password monitoring_url

    temporary="$backend_env.tmp.$$"
    cp --no-dereference "$backend_env" "$temporary"
    for assignment in \
        'LOG_MONITOR_CONFIG_REDIS_URL_FILE=/run/rageauth-v2-control-secrets/log-monitor-config-redis-url' \
        'LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64_FILE=/run/rageauth-v2-control-secrets/log-monitor-config-encryption-key-b64'
    do
        key="${assignment%%=*}"
        count="$(grep -c "^$key=" "$temporary" || true)"
        [ "$count" -le 1 ] || fail "Runtime migration setting is duplicated: $key"
        if [ "$count" -eq 1 ]; then
            grep -Fqx "$assignment" "$temporary" ||
                fail "Runtime migration setting has an unexpected value: $key"
        else
            printf '%s\n' "$assignment" >>"$temporary"
        fi
    done
    chown root:root "$temporary"
    chmod 0400 "$temporary"
    mv "$temporary" "$backend_env"

    temporary="$control_acl.tmp.$$"
    awk '
        NF >= 2 && $1 == "user" && $2 == "monitoring" { next }
        NF >= 2 && $1 == "user" && $2 == "backend" {
            backend += 1
            line = $0
            if (line !~ /(^| )resetchannels( |$)/) {
                line = line " resetchannels"
            }
            if (line !~ /(^| )&rq:\*( |$)/) {
                line = line " &rq:*"
            }
            print line
            next
        }
        { print }
        END { if (backend != 1) exit 42 }
    ' "$control_acl" >"$temporary"
    printf 'user monitoring on >%s resetkeys ~rageauth:monitoring:* +get +set +eval +incr +expire +ttl +ping +select\n' \
        "$(cat "$ROOT/offline/monitoring-redis")" >>"$temporary"
    [ "$(grep -c '^user backend ' "$temporary")" -eq 1 ] &&
        grep '^user backend ' "$temporary" |
            grep -Eq '(^| )resetchannels( |$)' &&
        grep '^user backend ' "$temporary" |
            grep -Eq '(^| )&rq:\*( |$)' ||
        fail "Runtime migration could not grant the RQ worker channel scope"
    [ "$(grep -c '^user monitoring ' "$temporary")" -eq 1 ] ||
        fail "Runtime migration could not create the monitoring Redis principal"
    chown 999:1000 "$temporary"
    chmod 0400 "$temporary"
    mv "$temporary" "$control_acl"

    CONTROL_REDIS_RESTARTED=true
    docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
        restart redis-control-v2 >/dev/null
    attempts=0
    while [ "$attempts" -lt 30 ]; do
        health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
            rageauth-v2-isolated-redis-control 2>/dev/null || true)"
        [ "$health" = healthy ] && return
        attempts=$((attempts + 1))
        sleep 2
    done
    fail "V2 control Redis did not become healthy after the runtime migration"
}

apply_application_manifest_runtime_migration() {
    manifest="$ROOT/storage/additional-applications.json"
    backend_env="$ROOT/config/backend.env"
    if [ ! -e "$manifest" ]; then
        temporary="$manifest.tmp.$$"
        printf '%s' '{"version":1,"applications":[]}' >"$temporary"
        chown 10001:10001 "$temporary"
        chmod 0400 "$temporary"
        mv "$temporary" "$manifest"
    fi
    assert_regular_file "$manifest"
    [ "$(stat -c '%a' "$manifest")" = 400 ] ||
        fail "Additional application manifest has an unsafe mode"
    [ "$(stat -c '%u:%g' "$manifest")" = 10001:10001 ] ||
        fail "Additional application manifest has an unsafe owner"
    python3 - "$manifest" <<'PY'
import json
import sys
from uuid import UUID

with open(sys.argv[1], encoding="utf-8") as handle:
    value = json.load(handle)
if not isinstance(value, dict) or set(value) != {"version", "applications"}:
    raise SystemExit("additional application manifest schema is invalid")
if value["version"] != 1 or isinstance(value["version"], bool):
    raise SystemExit("additional application manifest version is invalid")
entries = value["applications"]
if not isinstance(entries, list) or len(entries) > 16:
    raise SystemExit("additional application manifest count is invalid")
ids = set()
names = set()
for entry in entries:
    if not isinstance(entry, dict) or set(entry) != {"id", "name"}:
        raise SystemExit("additional application entry schema is invalid")
    try:
        application_id = UUID(entry["id"])
    except (TypeError, ValueError):
        raise SystemExit("additional application ID is invalid")
    name = entry["name"]
    if str(application_id) != entry["id"] or application_id.version != 4:
        raise SystemExit("additional application ID is not canonical UUIDv4")
    if not isinstance(name, str) or name != name.strip() or not 1 <= len(name) <= 255:
        raise SystemExit("additional application name is invalid")
    if application_id in ids or name.casefold() in names:
        raise SystemExit("additional application identity is duplicated")
    ids.add(application_id)
    names.add(name.casefold())
PY

    assignment='V2_ADDITIONAL_APPLICATIONS_FILE=/var/lib/rageauth-v2/additional-applications.json'
    count="$(grep -c '^V2_ADDITIONAL_APPLICATIONS_FILE=' "$backend_env" || true)"
    [ "$count" -le 1 ] || fail "Additional application setting is duplicated"
    temporary="$backend_env.applications.$$"
    if [ "$count" -eq 0 ]; then
        cp --no-dereference "$backend_env" "$temporary"
        printf '%s\n' "$assignment" >>"$temporary"
    else
        awk -v assignment="$assignment" '
            /^V2_ADDITIONAL_APPLICATIONS_FILE=/ { print assignment; seen++; next }
            { print }
            END { if (seen != 1) exit 42 }
        ' "$backend_env" >"$temporary" || {
            rm -f "$temporary"
            fail "Could not migrate the additional application setting"
        }
    fi
    chown root:root "$temporary"
    chmod 0400 "$temporary"
    mv "$temporary" "$backend_env"
}

on_exit() {
    status=$?
    trap - EXIT HUP INT TERM
    if [ "$status" -ne 0 ] && [ "$ROLLBACK_ARMED" = true ]; then
        restore_runtime
        if [ "$CONTROL_REDIS_RESTARTED" = true ]; then
            docker compose --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" \
                restart redis-control-v2 >"$BACKUP/rollback-redis.log" 2>&1 || true
        fi
        V2_RC6_ROOT="$ROOT" V2_RC6_ACTIVATE_PUBLIC_ROUTES=false \
            "$ROOT/deploy-v2-isolated.sh" >"$BACKUP/rollback.log" 2>&1 || true
        nginx_container="$(docker compose --env-file "$V1_ENV" \
            -f "$V1_COMPOSE" ps -q nginx 2>/dev/null || true)"
        if [ -n "$nginx_container" ]; then
            render_live_nginx_config "$V1_ROOT/nginx/nginx.conf" \
                "$V1_ROOT/nginx/snippets/locations.conf" "$nginx_container" || true
            docker exec "$nginx_container" nginx -t >/dev/null 2>&1 || true
            docker exec "$nginx_container" nginx -s reload >/dev/null 2>&1 || true
        fi
        printf 'V2 release upgrade failed; the prior isolated release was restored.\n' >&2
    fi
    [ -z "$SOURCE_TEMP" ] || rm -rf "$SOURCE_TEMP"
    exit "$status"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
case "$ACTIVATE" in true|false) ;; *) fail "V2_RC6_ACTIVATE_PUBLIC_ROUTES must be true or false" ;; esac
case "$ROOT" in /opt/rageauth-v2-isolated|/opt/rageauth-v2-isolated-*) ;; *) fail "V2 root is invalid" ;; esac
case "$RELEASE_ROOT" in /opt/rageauth-v2-isolated-build/releases/*) ;; *) fail "Release root is invalid" ;; esac
for command in awk basename cat chown chmod cmp cp curl date dd docker find flock grep id install mktemp mv openssl python3 rm sha256sum sh sleep sort stat tr wc xargs; do
    require_command "$command"
done
trap on_exit EXIT HUP INT TERM

[ -d "$ROOT" ] && [ ! -L "$ROOT" ] || fail "V2 deployment root is unsafe"
[ -d "$RELEASE_ROOT" ] && [ ! -L "$RELEASE_ROOT" ] || fail "V2 release root is unsafe"
[ -z "$(find "$RELEASE_ROOT" -xdev -type l -print -quit)" ] ||
    fail "V2 release contains a symbolic link"
[ -z "$(find "$RELEASE_ROOT" -xdev -perm /222 -print -quit)" ] ||
    fail "V2 release is writable"
assert_regular_file "$PINNED_RELEASE_KEY"
[ "$(stat -c '%a' "$PINNED_RELEASE_KEY")" = 444 ] ||
    fail "Pinned release key has an unsafe mode"
for file in \
    release-manifest.txt release-manifest.sig release-signing-public.pem \
    source.tar SHA256SUMS images.env
do
    assert_regular_file "$RELEASE_ROOT/$file"
done

exec 9>"$ROOT/.upgrade.lock"
flock -n 9 || fail "Another V2 release operation is already running"

cmp -s "$PINNED_RELEASE_KEY" "$RELEASE_ROOT/release-signing-public.pem" ||
    fail "Candidate release does not use the pinned release key"
(
    cd "$RELEASE_ROOT"
    sha256sum -c SHA256SUMS >/dev/null
) || fail "Candidate release checksum verification failed"
openssl pkeyutl -verify -rawin -pubin -inkey "$PINNED_RELEASE_KEY" \
    -in "$RELEASE_ROOT/release-manifest.txt" \
    -sigfile "$RELEASE_ROOT/release-manifest.sig" >/dev/null ||
    fail "Candidate release signature is invalid"

manifest="$RELEASE_ROOT/release-manifest.txt"
release_id="$(basename "$RELEASE_ROOT")"
[ "$(manifest_value format "$manifest")" = rageauth-v2-isolated-release-v1 ] ||
    fail "Candidate release format is unsupported"
[ "$(manifest_value profile "$manifest")" = single-vps-hardened-isolated ] ||
    fail "Candidate release profile is unsupported"
[ "$(manifest_value release_id "$manifest")" = "$release_id" ] ||
    fail "Candidate release ID does not match its directory"
source_commit="$(manifest_value source_commit "$manifest")"
source_tree_hash="$(manifest_value source_tree_sha256 "$manifest")"
source_archive_hash="$(manifest_value source_archive_sha256 "$manifest")"
evidence_hash="$(manifest_value evidence_sha256 "$manifest")"
printf '%s' "$source_commit" | grep -Eq '^[0-9a-f]{40}$' || fail "Source commit is invalid"
printf '%s' "$source_tree_hash$source_archive_hash$evidence_hash" |
    grep -Eq '^[0-9a-f]{192}$' || fail "Signed release hashes are invalid"
[ "$(sha256sum "$RELEASE_ROOT/source.tar" | awk '{print $1}')" = "$source_archive_hash" ] ||
    fail "Signed source archive hash does not match"
actual_evidence_hash="$({
    cd "$RELEASE_ROOT"
    find . -maxdepth 1 -type f \
        \( -name 'sbom-*.spdx.json' -o -name 'trivy-*.json' \) \
        -print0 | sort -z | xargs -0 sha256sum
} | sha256sum | awk '{print $1}')"
[ "$actual_evidence_hash" = "$evidence_hash" ] ||
    fail "Signed release evidence hash does not match"

[ "$(wc -l <"$RELEASE_ROOT/images.env" | tr -d ' ')" -eq 7 ] ||
    fail "Candidate image environment must contain exactly seven assignments"
for key in \
    V2_RC6_GATEWAY_IMAGE V2_RC6_BACKEND_IMAGE V2_RC6_FRONTEND_IMAGE \
    V2_RC6_POSTGRES_IMAGE V2_RC6_REDIS_IMAGE V2_RC6_NGINX_IMAGE \
    V2_RC6_RELEASE_ROOT
do
    [ "$(grep -c "^$key=" "$RELEASE_ROOT/images.env")" -eq 1 ] ||
        fail "Candidate image assignment is missing or duplicated: $key"
done
[ "$(awk -F= '{print $1}' "$RELEASE_ROOT/images.env" | sort -u | wc -l | tr -d ' ')" -eq 7 ] ||
    fail "Candidate image environment contains an unknown assignment"
[ "$(manifest_value V2_RC6_RELEASE_ROOT "$RELEASE_ROOT/images.env")" = "$RELEASE_ROOT" ] ||
    fail "Candidate image environment has a wrong release root"
for specification in \
    "gateway_image:V2_RC6_GATEWAY_IMAGE" \
    "backend_image:V2_RC6_BACKEND_IMAGE" \
    "frontend_image:V2_RC6_FRONTEND_IMAGE" \
    "postgres_image:V2_RC6_POSTGRES_IMAGE" \
    "redis_image:V2_RC6_REDIS_IMAGE" \
    "nginx_image:V2_RC6_NGINX_IMAGE"
do
    manifest_key="${specification%%:*}"
    env_key="${specification#*:}"
    image="$(manifest_value "$env_key" "$RELEASE_ROOT/images.env")"
    [ "$image" = "$(manifest_value "$manifest_key" "$manifest")" ] ||
        fail "Candidate image assignment differs from the signed manifest: $env_key"
    docker image inspect "$image" >/dev/null 2>&1 ||
        fail "Candidate image is not available locally: $env_key"
done

SOURCE_TEMP="$(mktemp -d /run/rageauth-v2-upgrade-source.XXXXXX)"
python3 - "$RELEASE_ROOT/source.tar" "$SOURCE_TEMP" <<'PY'
import pathlib
import shutil
import sys
import tarfile

archive = pathlib.Path(sys.argv[1])
root = pathlib.Path(sys.argv[2]).resolve()
with tarfile.open(archive, "r:") as source:
    for member in source.getmembers():
        pure = pathlib.PurePosixPath(member.name)
        if pure.is_absolute() or ".." in pure.parts:
            raise SystemExit("unsafe source archive path")
        target = (root / pathlib.Path(*pure.parts)).resolve()
        if root != target and root not in target.parents:
            raise SystemExit("source archive path escaped extraction root")
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
        elif member.isfile():
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(member) as reader, target.open("xb") as writer:
                shutil.copyfileobj(reader, writer)
        else:
            raise SystemExit("source archive contains a non-regular member")
PY
[ -z "$(find "$SOURCE_TEMP" -xdev -type l -print -quit)" ] ||
    fail "Extracted source contains a symbolic link"
actual_source_hash="$({ cd "$SOURCE_TEMP"; find . -type f -print0 | sort -z | xargs -0 sha256sum; } | sha256sum | awk '{print $1}')"
[ "$actual_source_hash" = "$source_tree_hash" ] || fail "Signed source tree hash does not match"
[ "$(cat "$SOURCE_TEMP/.release-commit")" = "$source_commit" ] ||
    fail "Signed source commit marker does not match"

for file in \
    docker-compose.v2-isolated.yml \
    isolated-portal-edge-nginx.conf \
    isolated-public-edge-nginx.conf \
    isolated-core-bridge-nginx.conf \
    isolated-admin-bridge-nginx.conf \
    nginx-v2-isolated-upstream.conf \
    nginx-v2-isolated-location.conf \
    provision-v2-isolated.sh \
    preflight-v2-isolated.sh \
    deploy-v2-isolated.sh \
    rollback-v2-isolated.sh \
    upgrade-v2-isolated-release.sh
do
    assert_regular_file "$SOURCE_TEMP/deploy/$file"
done
for script in provision-v2-isolated.sh preflight-v2-isolated.sh deploy-v2-isolated.sh rollback-v2-isolated.sh upgrade-v2-isolated-release.sh; do
    sh -n "$SOURCE_TEMP/deploy/$script" || fail "Candidate deployment script has invalid syntax: $script"
done

stamp="$(date -u '+%Y%m%dT%H%M%SZ')"
BACKUP="$ROOT/backups/upgrade-$stamp-$release_id"
install -d -m 0700 "$BACKUP/runtime" "$BACKUP/v1" "$BACKUP/migration"
for file in \
    docker-compose.v2-isolated.yml \
    isolated-portal-edge-nginx.conf \
    isolated-public-edge-nginx.conf \
    isolated-core-bridge-nginx.conf \
    isolated-admin-bridge-nginx.conf \
    nginx-v2-isolated-upstream.conf \
    nginx-v2-isolated-location.conf \
    provision-v2-isolated.sh \
    preflight-v2-isolated.sh \
    deploy-v2-isolated.sh \
    rollback-v2-isolated.sh \
    upgrade-v2-isolated-release.sh
do
    assert_regular_file "$ROOT/$file"
    cp -p "$ROOT/$file" "$BACKUP/runtime/$file"
done
cp -p "$COMPOSE_ENV" "$BACKUP/runtime/env.compose"
cp -p "$ROOT/.selected-release-id" "$BACKUP/runtime/selected-release-id"
assert_regular_file "$ROOT/config/backend.env"
assert_regular_file "$ROOT/redis/control/config/users.acl"
cp -p "$ROOT/config/backend.env" "$BACKUP/migration/backend.env"
cp -p "$ROOT/redis/control/config/users.acl" \
    "$BACKUP/migration/control-users.acl"
backup_optional_file monitoring-redis "$ROOT/offline/monitoring-redis"
backup_optional_file monitoring-config-encryption \
    "$ROOT/offline/monitoring-config-encryption"
backup_optional_file log-monitor-config-redis-url \
    "$ROOT/secrets/control/log-monitor-config-redis-url"
backup_optional_file log-monitor-config-encryption-key-b64 \
    "$ROOT/secrets/control/log-monitor-config-encryption-key-b64"
backup_optional_file additional-applications \
    "$ROOT/storage/additional-applications.json"
cp -p "$V1_ROOT/nginx/nginx.conf" "$BACKUP/v1/nginx.conf"
cp -p "$V1_ROOT/nginx/snippets/locations.conf" "$BACKUP/v1/locations.conf"
sha256sum "$V1_COMPOSE" "$V1_ENV" >"$BACKUP/v1/control-files.before"
docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q | sort >"$BACKUP/v1/containers.before"

awk -F= '
    NR == FNR { replacement[$1] = $0; wanted[$1] = 1; next }
    ($1 in replacement) { print replacement[$1]; seen[$1]++; next }
    { print }
    END { for (key in wanted) if (seen[key] != 1) exit 41 }
' "$RELEASE_ROOT/images.env" "$COMPOSE_ENV" >"$BACKUP/runtime/candidate.env.compose"
[ "$(wc -l <"$BACKUP/runtime/candidate.env.compose")" -eq "$(wc -l <"$COMPOSE_ENV")" ] ||
    fail "Candidate compose environment changed the assignment count"

ROLLBACK_ARMED=true
for file in \
    docker-compose.v2-isolated.yml \
    isolated-portal-edge-nginx.conf \
    isolated-public-edge-nginx.conf \
    isolated-core-bridge-nginx.conf \
    isolated-admin-bridge-nginx.conf \
    nginx-v2-isolated-upstream.conf \
    nginx-v2-isolated-location.conf
do
    install -o root -g root -m 0444 "$SOURCE_TEMP/deploy/$file" "$ROOT/$file"
done
for file in provision-v2-isolated.sh preflight-v2-isolated.sh deploy-v2-isolated.sh rollback-v2-isolated.sh; do
    install -o root -g root -m 0500 "$SOURCE_TEMP/deploy/$file" "$ROOT/$file"
done
install -o root -g root -m 0400 "$BACKUP/runtime/candidate.env.compose" "$COMPOSE_ENV"
printf '%s\n' "$release_id" >"$BACKUP/runtime/candidate-selected-release-id"
install -o root -g root -m 0444 "$BACKUP/runtime/candidate-selected-release-id" \
    "$ROOT/.selected-release-id"

apply_monitoring_runtime_migration
apply_application_manifest_runtime_migration

V2_RC6_ROOT="$ROOT" V2_RC6_ACTIVATE_PUBLIC_ROUTES="$ACTIVATE" \
    "$ROOT/deploy-v2-isolated.sh" >"$BACKUP/deploy.log" 2>&1
sha256sum -c "$BACKUP/v1/control-files.before" >/dev/null
docker compose --env-file "$V1_ENV" -f "$V1_COMPOSE" ps -q | sort >"$BACKUP/v1/containers.after"
cmp -s "$BACKUP/v1/containers.before" "$BACKUP/v1/containers.after" ||
    fail "A V1 container changed during the V2 upgrade"
if [ "$ACTIVATE" = false ]; then
    cmp -s "$BACKUP/v1/nginx.conf" "$V1_ROOT/nginx/nginx.conf" ||
        fail "V1 nginx configuration changed during a private V2 upgrade"
    cmp -s "$BACKUP/v1/locations.conf" \
        "$V1_ROOT/nginx/snippets/locations.conf" ||
        fail "V1 routes changed during a private V2 upgrade"
fi
install -o root -g root -m 0500 "$SOURCE_TEMP/deploy/upgrade-v2-isolated-release.sh" \
    "$ROOT/upgrade-v2-isolated-release.sh"
ROLLBACK_ARMED=false
printf 'RageAuth V2 isolated release %s is healthy. V1 containers were unchanged.\n' "$release_id"
