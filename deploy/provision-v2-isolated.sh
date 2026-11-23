#!/bin/sh
set -eu
umask 077

ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated}"
SCRIPT_ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
APPLICATION_NAME="${V2_RC6_APPLICATION_NAME:-RageAuth V2}"
ADMIN_USERNAME="${V2_RC6_ADMIN_USERNAME:-ragebytexyz@gmail.com}"
APPROVER_USERNAME="${V2_RC6_APPROVER_USERNAME:-rageauth-v2-approver}"
SIGNING_KEY_ID="${V2_RC6_SIGNING_KEY_ID:-single-host-rc6-20260801}"
STANDBY_SIGNING_KEY_ID="${V2_RC6_STANDBY_SIGNING_KEY_ID:-${SIGNING_KEY_ID}-next}"
LOADER_VERSION="${V2_RC6_LOADER_VERSION:-2.0.0}"
LICENSE_HARD_RESET_ENABLED="${V2_RC6_LICENSE_HARD_RESET_ENABLED:-false}"
ARTIFACT_SOURCE="${V2_RC6_ARTIFACT_SOURCE:-}"
PASSWORD_INPUT=""

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

cleanup() {
    if [ -n "$PASSWORD_INPUT" ]; then
        rm -f "$PASSWORD_INPUT"
    fi
}

require_image() {
    name="$1"
    value="$2"
    printf '%s' "$value" |
        grep -Eq '^(sha256:|[^[:space:]@]+@sha256:)[0-9a-f]{64}$' ||
        fail "$name must be an immutable image digest"
    docker image inspect "$value" >/dev/null 2>&1 || fail "$name is not available locally"
}

assert_regular_file() {
    path="$1"
    [ -f "$path" ] && [ ! -L "$path" ] || fail "Expected a regular file: $path"
}

write_text() {
    owner="$1"
    group="$2"
    mode="$3"
    path="$4"
    value="$5"
    temporary="$path.tmp.$$"
    [ ! -L "$path" ] || fail "Refusing to replace a symbolic link: $path"
    printf '%s' "$value" >"$temporary"
    chown "$owner:$group" "$temporary"
    chmod "$mode" "$temporary"
    mv -f "$temporary" "$path"
}

copy_exact() {
    owner="$1"
    group="$2"
    mode="$3"
    source="$4"
    target="$5"
    assert_regular_file "$source"
    [ ! -L "$target" ] || fail "Refusing to replace a symbolic link: $target"
    if [ -e "$target" ]; then
        assert_regular_file "$target"
        cmp -s "$source" "$target" || fail "Existing immutable file differs: $target"
        chown "$owner:$group" "$target"
        chmod "$mode" "$target"
        return
    fi
    temporary="$target.tmp.$$"
    cp --no-dereference "$source" "$temporary"
    chown "$owner:$group" "$temporary"
    chmod "$mode" "$temporary"
    mv "$temporary" "$target"
}

ensure_hex() {
    path="$1"
    bytes="$2"
    if [ ! -e "$path" ]; then
        write_text root root 0400 "$path" "$(openssl rand -hex "$bytes")"
    fi
    assert_regular_file "$path"
    expected_characters=$((bytes * 2))
    [ "$(wc -c <"$path" | tr -d ' ')" -eq "$expected_characters" ] &&
        grep -Eq "^[0-9a-f]{$expected_characters}$" "$path" ||
        fail "Stored hexadecimal secret has an invalid encoding: $path"
    chown root:root "$path"
    chmod 0400 "$path"
}

ensure_b64() {
    path="$1"
    bytes="$2"
    if [ ! -e "$path" ]; then
        write_text root root 0400 "$path" "$(openssl rand -base64 "$bytes" | tr -d '\n')"
    fi
    assert_regular_file "$path"
    decoded="$(mktemp /run/rageauth-v2-secret.XXXXXX)"
    if ! openssl base64 -A -d -in "$path" -out "$decoded" 2>/dev/null; then
        rm -f "$decoded"
        fail "Stored Base64 secret has an invalid encoding: $path"
    fi
    [ "$(wc -c <"$decoded" | tr -d ' ')" -eq "$bytes" ] || {
        rm -f "$decoded"
        fail "Stored Base64 secret has an invalid length: $path"
    }
    rm -f "$decoded"
    chown root:root "$path"
    chmod 0400 "$path"
}

base64_file() {
    openssl base64 -A -in "$1"
}

base64url_file() {
    openssl base64 -A -in "$1" | tr '+/' '-_' | tr -d '='
}

spki_pin() {
    openssl x509 -in "$1" -pubkey -noout 2>/dev/null |
        openssl pkey -pubin -outform DER 2>/dev/null |
        openssl dgst -sha256 -binary |
        openssl base64 -A
}

cert_fingerprint() {
    openssl x509 -in "$1" -outform DER 2>/dev/null |
        sha256sum |
        awk '{print $1}'
}

generate_ca() {
    key="$ROOT/offline/pki/ca.key"
    certificate="$ROOT/offline/pki/ca.pem"
    if [ -e "$key" ] || [ -e "$certificate" ]; then
        assert_regular_file "$key"
        assert_regular_file "$certificate"
        return
    fi
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key"
    openssl req -new -x509 -sha256 -days 3650 \
        -key "$key" \
        -subj '/CN=RageAuth V2 Isolated Internal CA/O=RageAuth' \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -out "$certificate"
    chmod 0400 "$key"
    chmod 0444 "$certificate"
}

generate_certificate() {
    name="$1"
    common_name="$2"
    usage="$3"
    sans="$4"
    key="$ROOT/offline/pki/$name.key"
    certificate="$ROOT/offline/pki/$name.pem"
    request="$ROOT/offline/pki/$name.csr.$$"
    extensions="$ROOT/offline/pki/$name.ext.$$"
    if [ -e "$key" ] || [ -e "$certificate" ]; then
        assert_regular_file "$key"
        assert_regular_file "$certificate"
        openssl x509 -checkend 2592000 -noout -in "$certificate" >/dev/null ||
            fail "Certificate expires within 30 days: $name"
        return
    fi
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key"
    openssl req -new -sha256 -key "$key" \
        -subj "/CN=$common_name/O=RageAuth" -out "$request"
    {
        printf 'basicConstraints=critical,CA:FALSE\n'
        printf 'keyUsage=critical,digitalSignature,keyEncipherment\n'
        printf 'extendedKeyUsage=%s\n' "$usage"
        printf 'subjectAltName=%s\n' "$sans"
        printf 'subjectKeyIdentifier=hash\n'
        printf 'authorityKeyIdentifier=keyid,issuer\n'
    } >"$extensions"
    openssl x509 -req -sha256 -days 397 \
        -in "$request" \
        -CA "$ROOT/offline/pki/ca.pem" \
        -CAkey "$ROOT/offline/pki/ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$extensions" \
        -out "$certificate"
    rm -f "$request" "$extensions"
    chmod 0400 "$key"
    chmod 0444 "$certificate"
}

validate_certificate() {
    name="$1"
    key="$ROOT/offline/pki/$name.key"
    certificate="$ROOT/offline/pki/$name.pem"
    assert_regular_file "$key"
    assert_regular_file "$certificate"
    openssl verify -CAfile "$ROOT/offline/pki/ca.pem" "$certificate" >/dev/null 2>&1 ||
        fail "Certificate validation failed: $name"
    certificate_key="$({ openssl x509 -in "$certificate" -pubkey -noout |
        openssl pkey -pubin -outform DER; } 2>/dev/null | sha256sum | awk '{print $1}')"
    private_key="$({ openssl pkey -in "$key" -pubout -outform DER; } 2>/dev/null |
        sha256sum | awk '{print $1}')"
    [ -n "$certificate_key" ] && [ "$certificate_key" = "$private_key" ] ||
        fail "Certificate and private key do not match: $name"
    chown root:root "$key" "$certificate"
    chmod 0400 "$key"
    chmod 0444 "$certificate"
}

ensure_encrypted_ed25519() {
    name="$1"
    key="$ROOT/offline/$name-private.pem"
    passphrase="$ROOT/offline/$name-passphrase"
    if [ -e "$key" ] || [ -e "$passphrase" ]; then
        assert_regular_file "$key"
        assert_regular_file "$passphrase"
    else
        ensure_hex "$passphrase" 32
        openssl genpkey -algorithm ED25519 \
            -aes-256-cbc -pass "file:$passphrase" -out "$key"
    fi
    ensure_hex "$passphrase" 32
    openssl pkey -in "$key" -passin "file:$passphrase" -noout >/dev/null 2>&1 ||
        fail "Encrypted Ed25519 key cannot be opened: $name"
    chown root:root "$key"
    chmod 0400 "$key"
}

ed25519_public_raw() {
    private_key="$1"
    passphrase="$2"
    output="$3"
    temporary="$output.tmp.$$"
    openssl pkey -in "$private_key" -passin "file:$passphrase" \
        -pubout -outform DER 2>/dev/null | tail -c 32 >"$temporary"
    [ "$(wc -c <"$temporary" | tr -d ' ')" -eq 32 ] ||
        fail "Could not extract an Ed25519 public key"
    chmod 0444 "$temporary"
    mv -f "$temporary" "$output"
}

render_env() {
    target="$1"
    owner="$2"
    content="$3"
    write_text "$owner" "$owner" 0400 "$target" "$content"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
case "$ROOT" in
    /opt/rageauth-v2-isolated|/opt/rageauth-v2-isolated-*) ;;
    *) fail "V2_RC6_ROOT must be an explicit /opt/rageauth-v2-isolated path" ;;
esac
[ ! -L "$ROOT" ] || fail "Deployment root must not be a symbolic link"
for command in awk basename cat chmod chown cmp cp date docker find grep id install mktemp mv openssl rm sed sha256sum tail tr wc; do
    require_command "$command"
done
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
printf '%s' "$APPLICATION_NAME" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9 ._()/+-]{0,254}$' ||
    fail "Application name is invalid"
printf '%s' "$ADMIN_USERNAME" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9@._+-]{2,127}$' ||
    fail "Administrator username is invalid"
printf '%s' "$APPROVER_USERNAME" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9@._+-]{2,127}$' ||
    fail "Approver username is invalid"
[ "$(printf '%s' "$ADMIN_USERNAME" | tr '[:upper:]' '[:lower:]')" != \
  "$(printf '%s' "$APPROVER_USERNAME" | tr '[:upper:]' '[:lower:]')" ] ||
    fail "Primary administrator and approver identities must differ"
printf '%s' "$SIGNING_KEY_ID" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{7,31}$' ||
    fail "Signing key ID is invalid"
printf '%s' "$STANDBY_SIGNING_KEY_ID" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{7,31}$' ||
    fail "Standby signing key ID is invalid"
[ "$STANDBY_SIGNING_KEY_ID" != "$SIGNING_KEY_ID" ] ||
    fail "Current and standby signing key IDs must differ"
printf '%s' "$LOADER_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$' ||
    fail "Loader version is invalid"
case "$LICENSE_HARD_RESET_ENABLED" in
    true|false) ;;
    *) fail "V2_RC6_LICENSE_HARD_RESET_ENABLED must be true or false" ;;
esac

GATEWAY_IMAGE="${V2_RC6_GATEWAY_IMAGE:?V2_RC6_GATEWAY_IMAGE is required}"
BACKEND_IMAGE="${V2_RC6_BACKEND_IMAGE:?V2_RC6_BACKEND_IMAGE is required}"
FRONTEND_IMAGE="${V2_RC6_FRONTEND_IMAGE:?V2_RC6_FRONTEND_IMAGE is required}"
POSTGRES_IMAGE="${V2_RC6_POSTGRES_IMAGE:?V2_RC6_POSTGRES_IMAGE is required}"
REDIS_IMAGE="${V2_RC6_REDIS_IMAGE:-redis@sha256:5cca2f8a01ef2264c52dac86f14ec6a5abe973a93331e1b62522cfc5e63e4691}"
NGINX_IMAGE="${V2_RC6_NGINX_IMAGE:-nginx@sha256:97d490c12ba55b4946b01546d1c3ed324e8d41ab1c9fcb2a616aa470620e5b46}"
RELEASE_ROOT="${V2_RC6_RELEASE_ROOT:?V2_RC6_RELEASE_ROOT is required}"
require_image V2_RC6_GATEWAY_IMAGE "$GATEWAY_IMAGE"
require_image V2_RC6_BACKEND_IMAGE "$BACKEND_IMAGE"
require_image V2_RC6_FRONTEND_IMAGE "$FRONTEND_IMAGE"
require_image V2_RC6_POSTGRES_IMAGE "$POSTGRES_IMAGE"
require_image V2_RC6_REDIS_IMAGE "$REDIS_IMAGE"
require_image V2_RC6_NGINX_IMAGE "$NGINX_IMAGE"
case "$RELEASE_ROOT" in
    /opt/rageauth-v2-isolated-build/releases/*) ;;
    *) fail "V2_RC6_RELEASE_ROOT must identify an isolated signed release" ;;
esac
[ -d "$RELEASE_ROOT" ] && [ ! -L "$RELEASE_ROOT" ] ||
    fail "The isolated release root is unsafe"
[ -z "$(find "$RELEASE_ROOT" -xdev -type l -print -quit)" ] ||
    fail "The isolated release contains a symbolic link"
for release_file in \
    release-manifest.txt release-manifest.sig release-signing-public.pem \
    source.tar SHA256SUMS images.env
do
    assert_regular_file "$RELEASE_ROOT/$release_file"
done
release_id="$(basename "$RELEASE_ROOT")"
grep -Fqx "release_id=$release_id" "$RELEASE_ROOT/release-manifest.txt" ||
    fail "The isolated release identity is invalid"
for specification in \
    "gateway_image:$GATEWAY_IMAGE" \
    "backend_image:$BACKEND_IMAGE" \
    "frontend_image:$FRONTEND_IMAGE" \
    "postgres_image:$POSTGRES_IMAGE" \
    "redis_image:$REDIS_IMAGE" \
    "nginx_image:$NGINX_IMAGE"
do
    name="${specification%%:*}"
    value="${specification#*:}"
    grep -Fqx "$name=$value" "$RELEASE_ROOT/release-manifest.txt" ||
        fail "The isolated release image manifest is inconsistent: $name"
done
openssl pkeyutl -verify -rawin -pubin \
    -inkey "$RELEASE_ROOT/release-signing-public.pem" \
    -in "$RELEASE_ROOT/release-manifest.txt" \
    -sigfile "$RELEASE_ROOT/release-manifest.sig" >/dev/null ||
    fail "The isolated release signature is invalid"
(
    cd "$RELEASE_ROOT"
    sha256sum -c SHA256SUMS >/dev/null
) || fail "The isolated release checksums are invalid"

install -d -m 0700 -o root -g root "$ROOT"
[ -z "$(find "$ROOT" -xdev -type l -print -quit)" ] ||
    fail "Symbolic links are not allowed below the deployment root"
for directory in \
    offline offline/pki identity config pki \
    secrets secrets/control secrets/frontend secrets/gateway secrets/public-edge \
    secrets/core-adapter-a secrets/core-adapter-b secrets/signer secrets/audit \
    secrets/core-bridge secrets/admin-bridge \
    postgres postgres/config postgres/data \
    redis redis/runtime redis/runtime/config redis/runtime/data \
    redis/control redis/control/config redis/control/data \
    storage storage/files storage/core-export logs logs/control \
    logs/gateway-a logs/gateway-b audit-data artifacts backups
do
    install -d -m 0700 -o root -g root "$ROOT/$directory"
done
chown 70:70 "$ROOT/postgres/data"
chmod 0700 "$ROOT/postgres/data"
chown 999:1000 "$ROOT/redis/runtime/data" "$ROOT/redis/control/data"
chmod 0700 "$ROOT/redis/runtime/data" "$ROOT/redis/control/data"
for directory in storage storage/files storage/core-export logs/control logs/gateway-a logs/gateway-b audit-data artifacts; do
    chown 10001:10001 "$ROOT/$directory"
    chmod 0700 "$ROOT/$directory"
done
additional_applications_manifest="$ROOT/storage/additional-applications.json"
if [ ! -e "$additional_applications_manifest" ]; then
    write_text 10001 10001 0400 "$additional_applications_manifest" \
        '{"version":1,"applications":[]}'
fi
assert_regular_file "$additional_applications_manifest"
chown 10001:10001 "$additional_applications_manifest"
chmod 0400 "$additional_applications_manifest"
for directory in secrets/control secrets/frontend secrets/gateway secrets/core-adapter-a secrets/core-adapter-b secrets/signer secrets/audit; do
    chown 10001:10001 "$ROOT/$directory"
    chmod 0700 "$ROOT/$directory"
done
for directory in secrets/core-bridge secrets/admin-bridge; do
    chown 101:101 "$ROOT/$directory"
    chmod 0700 "$ROOT/$directory"
done
chown 101:101 "$ROOT/secrets/public-edge"
chmod 0700 "$ROOT/secrets/public-edge"
chown 70:70 "$ROOT/postgres/config"
chmod 0700 "$ROOT/postgres/config"
chown 999:1000 "$ROOT/redis/runtime/config" "$ROOT/redis/control/config"
chmod 0700 "$ROOT/redis/runtime/config" "$ROOT/redis/control/config"

for deployment_file in \
    docker-compose.v2-isolated.yml \
    isolated-portal-edge-nginx.conf \
    isolated-public-edge-nginx.conf \
    isolated-core-bridge-nginx.conf \
    isolated-admin-bridge-nginx.conf \
    nginx-v2-isolated-upstream.conf \
    nginx-v2-isolated-location.conf
do
    copy_exact root root 0444 "$SCRIPT_ROOT/$deployment_file" "$ROOT/$deployment_file"
done
for deployment_script in \
    provision-v2-isolated.sh \
    preflight-v2-isolated.sh \
    deploy-v2-isolated.sh \
    upgrade-v2-isolated-release.sh \
    rollback-v2-isolated.sh
do
    copy_exact root root 0500 "$SCRIPT_ROOT/$deployment_script" "$ROOT/$deployment_script"
done
copy_exact root root 0444 "$RELEASE_ROOT/release-signing-public.pem" \
    "$ROOT/offline/release-signing-public.pem"

application_id_file="$ROOT/identity/application-id"
if [ ! -e "$application_id_file" ]; then
    candidate="${V2_RC6_APPLICATION_ID:-$(cat /proc/sys/kernel/random/uuid)}"
    printf '%s' "$candidate" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' ||
        fail "V2 application ID must be a canonical UUIDv4"
    write_text root root 0400 "$application_id_file" "$candidate"
fi
APPLICATION_ID="$(cat "$application_id_file")"
printf '%s' "$APPLICATION_ID" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' ||
    fail "Stored V2 application ID is invalid"

generate_ca
for specification in \
    'postgres-server|postgres-v2|serverAuth|DNS:postgres-v2' \
    'postgres-client|rageauth_v2|clientAuth|DNS:rageauth-v2-control' \
    'redis-runtime-server|redis-runtime-v2|serverAuth|DNS:redis-runtime-v2' \
    'redis-control-server|redis-control-v2|serverAuth|DNS:redis-control-v2' \
    'gateway-client|gateway-v2|clientAuth|DNS:gateway-v2' \
    'core-adapter-a|core-adapter-a|serverAuth|DNS:core-adapter-a' \
    'core-adapter-b|core-adapter-b|serverAuth|DNS:core-adapter-b' \
    'core-bridge|core-bridge|serverAuth|DNS:core-bridge' \
    'core-bridge-next|core-bridge|serverAuth|DNS:core-bridge' \
    'admin-bridge|admin-bridge|serverAuth|DNS:admin-bridge' \
    'admin-bridge-next|admin-bridge|serverAuth|DNS:admin-bridge' \
    'admin-client|rageauth-v2-control|clientAuth|DNS:rageauth-v2-control' \
    'signer|signer-v2|serverAuth|DNS:signer-v2' \
    'signer-next|signer-v2|serverAuth|DNS:signer-v2' \
    'audit|audit-v2|serverAuth|DNS:audit-v2' \
    'audit-next|audit-v2|serverAuth|DNS:audit-v2' \
    'public-edge-active|91.208.206.112|serverAuth|IP:91.208.206.112' \
    'public-edge-standby|91.208.206.112|serverAuth|IP:91.208.206.112'
do
    old_ifs="$IFS"
    IFS='|'
    set -- $specification
    IFS="$old_ifs"
    generate_certificate "$1" "$2" "$3" "$4"
    validate_certificate "$1"
done

ensure_encrypted_ed25519 v2-signing
ensure_encrypted_ed25519 v2-signing-standby
ensure_encrypted_ed25519 admin-approval
ed25519_public_raw "$ROOT/offline/v2-signing-private.pem" \
    "$ROOT/offline/v2-signing-passphrase" "$ROOT/pki/v2-signing-public.raw"
ed25519_public_raw "$ROOT/offline/v2-signing-standby-private.pem" \
    "$ROOT/offline/v2-signing-standby-passphrase" "$ROOT/pki/v2-signing-standby-public.raw"
ed25519_public_raw "$ROOT/offline/admin-approval-private.pem" \
    "$ROOT/offline/admin-approval-passphrase" "$ROOT/pki/admin-approval-public.raw"

for name in \
    gateway-redis adapter-redis signer-redis audit-redis backend-redis monitoring-redis health-redis \
    gateway-api-key gateway-api-secret backend-session admin-api-key \
    admin-signing-key manifest-signing-key audit-record-key \
    frontend-auth-secret database-password admin-password approver-password \
    backend-secret-key
do
    ensure_hex "$ROOT/offline/$name" 48
done
for name in \
    gateway-request-signing gateway-response-signing session-encryption \
    signing-service-shared remote-audit-shared inventory-encryption \
    adapter-session-index adapter-session-encryption adapter-session-signing \
    audit-chain monitoring-config-encryption backend-secret-crypto backend-file-crypto \
    backend-request-key-crypto backend-response-key-crypto
do
    ensure_b64 "$ROOT/offline/$name" 32
done

admin_hash="$ROOT/secrets/control/admin-password-hash"
approver_hash="$ROOT/secrets/control/approver-password-hash"
for legacy_input in \
    "$ROOT/secrets/control/admin-password.input" \
    "$ROOT/secrets/control/approver-password.input"
do
    if [ -e "$legacy_input" ]; then
        assert_regular_file "$legacy_input"
        rm -f "$legacy_input"
    fi
done
for mapping in "admin-password:$admin_hash" "approver-password:$approver_hash"; do
    source_name="${mapping%%:*}"
    target="${mapping#*:}"
    if [ ! -e "$target" ]; then
        PASSWORD_INPUT="$(mktemp /run/rageauth-v2-password.XXXXXX)"
        cp --no-dereference "$ROOT/offline/$source_name" "$PASSWORD_INPUT"
        chown 10001:10001 "$PASSWORD_INPUT"
        chmod 0400 "$PASSWORD_INPUT"
        if ! docker run --rm --user 10001:10001 \
            --read-only --cap-drop ALL --security-opt no-new-privileges \
            --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,uid=10001,gid=10001 \
            -e PASSWORD_INPUT_FILE=/run/rageauth-password-input \
            -e PASSWORD_HASH_OUTPUT_FILE="/run/rageauth-password-output/$(basename "$target")" \
            -v "$PASSWORD_INPUT:/run/rageauth-password-input:ro" \
            -v "$ROOT/secrets/control:/run/rageauth-password-output:rw" \
            "$BACKEND_IMAGE" \
            python -m authgate.entrypoints.scripts.hash_password_file >/dev/null; then
            fail "Could not hash $source_name"
        fi
        rm -f "$PASSWORD_INPUT"
        PASSWORD_INPUT=""
    fi
    assert_regular_file "$target"
    grep -Eq '^\$argon2id\$' "$target" || fail "Stored password hash is invalid: $target"
    chown 10001:10001 "$target"
    chmod 0400 "$target"
done

ca="$ROOT/offline/pki/ca.pem"
control="$ROOT/secrets/control"
scoped_admins="$control/scoped-admin-accounts.json"
if [ ! -e "$scoped_admins" ]; then
    write_text 10001 10001 0400 "$scoped_admins" \
        '{"version":1,"administrators":[]}'
fi
assert_regular_file "$scoped_admins"
chown 10001:10001 "$scoped_admins"
chmod 0400 "$scoped_admins"
copy_exact 10001 10001 0400 "$ca" "$control/internal-ca.pem"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/postgres-client.pem" "$control/database-client.pem"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/postgres-client.key" "$control/database-client.key"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/admin-client.pem" "$control/admin-gateway-client.pem"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/admin-client.key" "$control/admin-gateway-client.key"
copy_exact 10001 10001 0400 "$ROOT/offline/admin-api-key" "$control/gateway-admin-key"
copy_exact 10001 10001 0400 "$ROOT/offline/admin-signing-key" "$control/gateway-admin-signing-key"
approval_plain="$ROOT/secrets/control/gateway-admin-approval-private.pem"
if [ ! -e "$approval_plain" ]; then
    temporary="$approval_plain.tmp.$$"
    openssl pkey -in "$ROOT/offline/admin-approval-private.pem" \
        -passin "file:$ROOT/offline/admin-approval-passphrase" -out "$temporary"
    chown 10001:10001 "$temporary"
    chmod 0400 "$temporary"
    mv "$temporary" "$approval_plain"
fi
assert_regular_file "$approval_plain"
approval_plain_public="$({ openssl pkey -in "$approval_plain" -pubout -outform DER |
    tail -c 32; } 2>/dev/null | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
[ "$approval_plain_public" = "$(base64url_file "$ROOT/pki/admin-approval-public.raw")" ] ||
    fail "Control-plane approval private key does not match its pinned public key"
chown 10001:10001 "$approval_plain"
chmod 0400 "$approval_plain"
for mapping in \
    "backend-secret-key:secret-key" \
    "backend-secret-crypto:secret-crypto-master-key-b64" \
    "backend-file-crypto:file-crypto-master-key-b64" \
    "backend-request-key-crypto:request-signing-key-crypto-master-key-b64" \
    "backend-response-key-crypto:response-signing-key-crypto-master-key-b64"
do
    copy_exact 10001 10001 0400 "$ROOT/offline/${mapping%%:*}" "$control/${mapping#*:}"
done
copy_exact 10001 10001 0400 "$ROOT/offline/monitoring-config-encryption" \
    "$control/log-monitor-config-encryption-key-b64"

database_password="$(cat "$ROOT/offline/database-password")"
database_uri="postgresql+psycopg://rageauth_v2:$database_password@postgres-v2:5432/rageauth_v2?connect_timeout=5&sslmode=verify-full&sslrootcert=/run/rageauth-v2-control-secrets/internal-ca.pem&sslcert=/run/rageauth-v2-control-secrets/database-client.pem&sslkey=/run/rageauth-v2-control-secrets/database-client.key"
write_text 10001 10001 0400 "$control/database-uri" "$database_uri"
backend_redis_password="$(cat "$ROOT/offline/backend-redis")"
backend_redis_base="rediss://backend:$backend_redis_password@redis-control-v2:6379"
backend_redis_query='ssl_cert_reqs=required&ssl_ca_certs=/run/rageauth-v2-control-secrets/internal-ca.pem'
write_text 10001 10001 0400 "$control/redis-url" "$backend_redis_base/8?$backend_redis_query"
write_text 10001 10001 0400 "$control/event-queue-redis-url" "$backend_redis_base/9?$backend_redis_query"
monitoring_redis_password="$(cat "$ROOT/offline/monitoring-redis")"
monitoring_redis_base="rediss://monitoring:$monitoring_redis_password@redis-control-v2:6379"
write_text 10001 10001 0400 "$control/log-monitor-config-redis-url" \
    "$monitoring_redis_base/10?$backend_redis_query"

copy_exact 10001 10001 0400 "$ROOT/offline/frontend-auth-secret" "$ROOT/secrets/frontend/auth-secret"

gateway="$ROOT/secrets/gateway"
for mapping in \
    'gateway-api-key:RAGEAUTH_API_KEY' \
    'gateway-api-secret:RAGEAUTH_API_SECRET' \
    'gateway-request-signing:RAGEAUTH_REQUEST_SIGNING_KEY' \
    'gateway-response-signing:RAGEAUTH_RESPONSE_SIGNING_KEY' \
    'backend-session:BACKEND_SESSION_SECRET' \
    'session-encryption:SESSION_ENCRYPTION_KEY' \
    'admin-api-key:LOADER_GATEWAY_ADMIN_KEY' \
    'admin-signing-key:LOADER_GATEWAY_ADMIN_SIGNING_KEY' \
    'manifest-signing-key:LOADER_MANIFEST_SIGNING_KEY' \
    'audit-record-key:LOG_MONITOR_HASH_KEY' \
    'signing-service-shared:V2_SIGNING_SERVICE_SHARED_KEY_B64' \
    'remote-audit-shared:REMOTE_AUDIT_SHARED_KEY_B64' \
    'inventory-encryption:V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64'
do
    copy_exact 10001 10001 0400 "$ROOT/offline/${mapping%%:*}" "$gateway/${mapping#*:}"
done
write_text 10001 10001 0400 "$gateway/REDIS_URL" \
    "rediss://gateway:$(cat "$ROOT/offline/gateway-redis")@redis-runtime-v2:6379"
write_text 10001 10001 0400 "$gateway/REDIS_CA_B64" "$(base64_file "$ca")"
write_text 10001 10001 0400 "$gateway/INTERNAL_SERVICE_CLIENT_CERT_B64" \
    "$(base64_file "$ROOT/offline/pki/gateway-client.pem")"
write_text 10001 10001 0400 "$gateway/INTERNAL_SERVICE_CLIENT_KEY_B64" \
    "$(base64_file "$ROOT/offline/pki/gateway-client.key")"
write_text 10001 10001 0400 "$gateway/INTERNAL_SERVICE_CA_B64" "$(base64_file "$ca")"

for replica in a b; do
    adapter="$ROOT/secrets/core-adapter-$replica"
    for mapping in \
        'gateway-api-key:CORE_ADAPTER_INBOUND_API_KEY' \
        'gateway-api-secret:CORE_ADAPTER_INBOUND_API_SECRET' \
        'gateway-request-signing:CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64' \
        'gateway-response-signing:CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64' \
        'adapter-session-index:CORE_ADAPTER_SESSION_INDEX_KEY_B64' \
        'adapter-session-encryption:CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64' \
        'adapter-session-signing:CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64'
    do
        copy_exact 10001 10001 0400 "$ROOT/offline/${mapping%%:*}" "$adapter/${mapping#*:}"
    done
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_SERVER_CERT_B64" \
        "$(base64_file "$ROOT/offline/pki/core-adapter-$replica.pem")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_SERVER_KEY_B64" \
        "$(base64_file "$ROOT/offline/pki/core-adapter-$replica.key")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_CLIENT_CA_B64" "$(base64_file "$ca")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_REDIS_URL" \
        "rediss://adapter:$(cat "$ROOT/offline/adapter-redis")@redis-runtime-v2:6379"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_REDIS_CA_B64" "$(base64_file "$ca")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_UPSTREAM_CA_B64" "$(base64_file "$ca")"
done

signer="$ROOT/secrets/signer"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/signer.pem" "$signer/TRUST_SERVICE_SERVER_CERT_PEM"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/signer.key" "$signer/TRUST_SERVICE_SERVER_KEY_PEM"
copy_exact 10001 10001 0400 "$ca" "$signer/TRUST_SERVICE_CLIENT_CA_PEM"
copy_exact 10001 10001 0400 "$ROOT/offline/signing-service-shared" "$signer/TRUST_SERVICE_SHARED_KEY_B64"
write_text 10001 10001 0400 "$signer/TRUST_SERVICE_REDIS_URL" \
    "rediss://signer:$(cat "$ROOT/offline/signer-redis")@redis-runtime-v2:6379"
copy_exact 10001 10001 0400 "$ca" "$signer/TRUST_SERVICE_REDIS_CA_PEM"
copy_exact 10001 10001 0400 "$ROOT/offline/v2-signing-private.pem" "$signer/TRUST_SIGNING_PRIVATE_KEY_PEM"
copy_exact 10001 10001 0400 "$ROOT/offline/v2-signing-passphrase" "$signer/TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE"

audit="$ROOT/secrets/audit"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/audit.pem" "$audit/TRUST_SERVICE_SERVER_CERT_PEM"
copy_exact 10001 10001 0400 "$ROOT/offline/pki/audit.key" "$audit/TRUST_SERVICE_SERVER_KEY_PEM"
copy_exact 10001 10001 0400 "$ca" "$audit/TRUST_SERVICE_CLIENT_CA_PEM"
copy_exact 10001 10001 0400 "$ROOT/offline/remote-audit-shared" "$audit/TRUST_SERVICE_SHARED_KEY_B64"
write_text 10001 10001 0400 "$audit/TRUST_SERVICE_REDIS_URL" \
    "rediss://audit:$(cat "$ROOT/offline/audit-redis")@redis-runtime-v2:6379"
copy_exact 10001 10001 0400 "$ca" "$audit/TRUST_SERVICE_REDIS_CA_PEM"
copy_exact 10001 10001 0400 "$ROOT/offline/audit-chain" "$audit/TRUST_AUDIT_CHAIN_KEY_B64"
copy_exact 10001 10001 0400 "$ROOT/offline/audit-record-key" "$audit/TRUST_AUDIT_RECORD_KEY"

copy_exact 101 101 0400 "$ROOT/offline/pki/core-bridge.pem" "$ROOT/secrets/core-bridge/server.pem"
copy_exact 101 101 0400 "$ROOT/offline/pki/core-bridge.key" "$ROOT/secrets/core-bridge/server.key"
copy_exact 101 101 0400 "$ROOT/offline/pki/admin-bridge.pem" "$ROOT/secrets/admin-bridge/server.pem"
copy_exact 101 101 0400 "$ROOT/offline/pki/admin-bridge.key" "$ROOT/secrets/admin-bridge/server.key"
copy_exact 101 101 0400 "$ca" "$ROOT/secrets/admin-bridge/client-ca.pem"
copy_exact 101 101 0400 "$ROOT/offline/pki/public-edge-active.pem" "$ROOT/secrets/public-edge/server.pem"
copy_exact 101 101 0400 "$ROOT/offline/pki/public-edge-active.key" "$ROOT/secrets/public-edge/server.key"
copy_exact 101 101 0400 "$ca" "$ROOT/secrets/public-edge/ca.pem"
copy_exact root root 0444 "$ca" "$ROOT/v2-public-edge-ca.pem"

postgres_config="$ROOT/postgres/config"
copy_exact 70 70 0400 "$ROOT/offline/database-password" "$postgres_config/db-password"
copy_exact 70 70 0400 "$ROOT/offline/pki/postgres-server.pem" "$postgres_config/server.pem"
copy_exact 70 70 0400 "$ROOT/offline/pki/postgres-server.key" "$postgres_config/server.key"
copy_exact 70 70 0400 "$ca" "$postgres_config/ca.pem"
write_text 70 70 0400 "$postgres_config/postgresql.conf" "listen_addresses = '*'
port = 5432
ssl = on
ssl_cert_file = '/run/rageauth-postgres/server.pem'
ssl_key_file = '/run/rageauth-postgres/server.key'
ssl_ca_file = '/run/rageauth-postgres/ca.pem'
ssl_min_protocol_version = 'TLSv1.2'
password_encryption = 'scram-sha-256'
max_connections = 60
shared_buffers = '128MB'
work_mem = '4MB'
maintenance_work_mem = '32MB'
log_connections = on
log_disconnections = on
log_statement = 'ddl'
log_min_duration_statement = 1000
log_line_prefix = '%m [%p] %u@%d '
timezone = 'UTC'
"
write_text 70 70 0400 "$postgres_config/pg_hba.conf" "local all all trust
hostssl all rageauth_v2 10.66.2.0/28 scram-sha-256 clientcert=verify-full
host all all 0.0.0.0/0 reject
host all all ::0/0 reject
"

runtime_redis_config="$ROOT/redis/runtime/config"
control_redis_config="$ROOT/redis/control/config"
for redis_mapping in \
    "runtime:$runtime_redis_config:redis-runtime-server" \
    "control:$control_redis_config:redis-control-server"
do
    redis_role="${redis_mapping%%:*}"
    redis_remainder="${redis_mapping#*:}"
    redis_config="${redis_remainder%%:*}"
    redis_certificate="${redis_remainder#*:}"
    copy_exact 999 1000 0400 "$ROOT/offline/pki/$redis_certificate.pem" "$redis_config/server.pem"
    copy_exact 999 1000 0400 "$ROOT/offline/pki/$redis_certificate.key" "$redis_config/server.key"
    copy_exact 999 1000 0400 "$ca" "$redis_config/ca.pem"
    copy_exact 999 1000 0400 "$ROOT/offline/health-redis" "$redis_config/health-password"
    write_text 999 1000 0400 "$redis_config/redis.conf" "bind 0.0.0.0
protected-mode yes
port 0
tls-port 6379
tls-cert-file /run/rageauth-redis/server.pem
tls-key-file /run/rageauth-redis/server.key
tls-ca-cert-file /run/rageauth-redis/ca.pem
tls-auth-clients no
tls-protocols 'TLSv1.2 TLSv1.3'
tls-session-caching no
aclfile /run/rageauth-redis/users.acl
dir /data
appendonly yes
appendfsync everysec
save 900 1
save 300 10
save 60 10000
maxmemory 192mb
maxmemory-policy noeviction
timeout 0
tcp-keepalive 60
databases 16
loglevel notice
"
done
write_text 999 1000 0400 "$runtime_redis_config/users.acl" "user default off
user gateway on >$(cat "$ROOT/offline/gateway-redis") resetkeys ~rageauth:loader-gateway:* ~rageauth:v2:login-challenge:* ~rageauth:v2:device-binding:* ~rageauth:v2:device-continuity:* ~rageauth:v2:device-operation:* ~rageauth:v2:artifact-* ~rageauth:v2:maintenance-restart:* ~rageauth:monitoring:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user adapter on >$(cat "$ROOT/offline/adapter-redis") resetkeys ~rageauth:v2:core-adapter:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user signer on >$(cat "$ROOT/offline/signer-redis") resetkeys ~rageauth:v2:trust:signer:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user audit on >$(cat "$ROOT/offline/audit-redis") resetkeys ~rageauth:v2:trust:audit:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user health on >$(cat "$ROOT/offline/health-redis") resetkeys +ping
"
write_text 999 1000 0400 "$control_redis_config/users.acl" "user default off
user backend on >$(cat "$ROOT/offline/backend-redis") resetkeys ~* resetchannels &rq:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -shutdown -slaveof
user monitoring on >$(cat "$ROOT/offline/monitoring-redis") resetkeys ~rageauth:monitoring:* +get +set +eval +incr +expire +ttl +ping +select
user health on >$(cat "$ROOT/offline/health-redis") resetkeys +ping
"

gateway_client_fingerprint="$(cert_fingerprint "$ROOT/offline/pki/gateway-client.pem")"
adapter_pin_a="$(spki_pin "$ROOT/offline/pki/core-adapter-a.pem")"
adapter_pin_b="$(spki_pin "$ROOT/offline/pki/core-adapter-b.pem")"
core_pin="$(spki_pin "$ROOT/offline/pki/core-bridge.pem")"
core_pin_next="$(spki_pin "$ROOT/offline/pki/core-bridge-next.pem")"
admin_pin="$(spki_pin "$ROOT/offline/pki/admin-bridge.pem")"
admin_pin_next="$(spki_pin "$ROOT/offline/pki/admin-bridge-next.pem")"
signer_pin="$(spki_pin "$ROOT/offline/pki/signer.pem")"
signer_pin_next="$(spki_pin "$ROOT/offline/pki/signer-next.pem")"
audit_pin="$(spki_pin "$ROOT/offline/pki/audit.pem")"
audit_pin_next="$(spki_pin "$ROOT/offline/pki/audit-next.pem")"
edge_pin="$(spki_pin "$ROOT/offline/pki/public-edge-active.pem")"
edge_pin_next="$(spki_pin "$ROOT/offline/pki/public-edge-standby.pem")"
approval_public="$(base64url_file "$ROOT/pki/admin-approval-public.raw")"
signing_public="$(base64url_file "$ROOT/pki/v2-signing-public.raw")"
standby_signing_public="$(base64url_file "$ROOT/pki/v2-signing-standby-public.raw")"

backend_env="ENVIRONMENT=production
PROJECT_NAME=RageAuth V2
API_PREFIX=/v2-control-api
DATABASE_URI_FILE=/run/rageauth-v2-control-secrets/database-uri
DATABASE_ECHO=false
ADMIN_USERNAME=$ADMIN_USERNAME
ADMIN_PASSWORD_FILE=/run/rageauth-v2-control-secrets/admin-password-hash
SECRET_KEY_FILE=/run/rageauth-v2-control-secrets/secret-key
SECRET_CRYPTO_MASTER_KEY_B64_FILE=/run/rageauth-v2-control-secrets/secret-crypto-master-key-b64
FILE_CRYPTO_MASTER_KEY_B64_FILE=/run/rageauth-v2-control-secrets/file-crypto-master-key-b64
REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64_FILE=/run/rageauth-v2-control-secrets/request-signing-key-crypto-master-key-b64
RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64_FILE=/run/rageauth-v2-control-secrets/response-signing-key-crypto-master-key-b64
LOCAL_FILE_STORAGE_PATH=/var/lib/rageauth-v2/files
REDIS_URL_FILE=/run/rageauth-v2-control-secrets/redis-url
EVENT_QUEUE_REDIS_URL_FILE=/run/rageauth-v2-control-secrets/event-queue-redis-url
RATE_LIMIT_REDIS_URL_FILE=/run/rageauth-v2-control-secrets/redis-url
LOG_MONITOR_CONFIG_REDIS_URL_FILE=/run/rageauth-v2-control-secrets/log-monitor-config-redis-url
LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64_FILE=/run/rageauth-v2-control-secrets/log-monitor-config-encryption-key-b64
V2_CONTROL_PLANE_ENABLED=true
V2_LICENSE_HARD_RESET_ENABLED=$LICENSE_HARD_RESET_ENABLED
V2_APPLICATION_ID=$APPLICATION_ID
V2_APPLICATION_NAME=$APPLICATION_NAME
V2_ADDITIONAL_APPLICATIONS_FILE=/var/lib/rageauth-v2/additional-applications.json
V2_GATEWAY_ADMIN_BASE_URL=https://admin-bridge:3443/admin
V2_GATEWAY_ADMIN_KEY_FILE=/run/rageauth-v2-control-secrets/gateway-admin-key
V2_GATEWAY_ADMIN_SIGNING_KEY_FILE=/run/rageauth-v2-control-secrets/gateway-admin-signing-key
V2_GATEWAY_ADMIN_CA_FILE=/run/rageauth-v2-control-secrets/internal-ca.pem
V2_GATEWAY_ADMIN_CLIENT_CERT_FILE=/run/rageauth-v2-control-secrets/admin-gateway-client.pem
V2_GATEWAY_ADMIN_CLIENT_KEY_FILE=/run/rageauth-v2-control-secrets/admin-gateway-client.key
V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64=$admin_pin
V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64=$admin_pin_next
V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE=/run/rageauth-v2-control-secrets/gateway-admin-approval-private.pem
V2_APPROVER_USERNAME=$APPROVER_USERNAME
V2_APPROVER_PASSWORD_HASH_FILE=/run/rageauth-v2-control-secrets/approver-password-hash
V2_SCOPED_ADMIN_ACCOUNTS_FILE=/run/rageauth-v2-control-secrets/scoped-admin-accounts.json
V2_GATEWAY_REQUEST_TIMEOUT_SECONDS=5
V2_GATEWAY_MAX_RESPONSE_BYTES=1048576
CORS_ALLOWED_ORIGINS=https://api.ragebyte.xyz
TRUSTED_HOSTS=api.ragebyte.xyz,v2-core.internal,127.0.0.1
TRUST_PROXY_HEADERS=true
FORCE_HTTPS=true
SECURITY_HEADERS_ENABLED=true
RATE_LIMITING_ENABLED=true
RATE_LIMIT_GENERAL_PER_MINUTE=600
RATE_LIMIT_AUTH_PER_MINUTE=10
RATE_LIMIT_WRITE_PER_MINUTE=120
RESELLER_INTEGRATION_PUBLIC_BASE_URL=https://api.ragebyte.xyz/v2-control-api/reseller/instances
RESELLER_INTEGRATION_DOCUMENTATION_URL=https://api.ragebyte.xyz/v2-admin/documentation/v2-reseller-integration
RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS=90
RESELLER_INTEGRATION_MAX_BODY_BYTES=1048576
RESELLER_INTEGRATION_MAX_RESPONSE_BYTES=16777216
MAX_REQUEST_BODY_BYTES=54525952
REQUIRE_STRONG_SECRETS=true
WEBHOOK_ALLOW_PRIVATE_URLS=false
WEBHOOK_REQUIRE_HTTPS=true
ALLOW_PASSWORD_RESET_TOKEN_RESPONSE=false
SECURITY_AUDIT_LOG_PATH=/var/log/rageauth-v2-control/security-audit.log
SECURITY_AUDIT_LOG_REQUIRED=true
OPERATIONAL_AUDIT_ENABLED=true
OPERATIONAL_AUDIT_REQUESTS=true
OPERATIONAL_AUDIT_COMMANDS=true
OPERATIONAL_AUDIT_WORKER_JOBS=true
OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS=false
LOG_MONITOR_SERVICE_NAME=rageauth-v2-control
LOG_MONITOR_INCLUDE_IP=false
PUBLIC_STATUS_FRONTEND_HEALTH_URL=http://frontend-v2:3000/v2-admin/api/health
PUBLIC_STATUS_RAGEBYTE_GATEWAY_URL=http://gateway-a:3000
PUBLIC_STATUS_COD_GATEWAY_URL=http://gateway-b:3000
DISCORD_BOT_ENABLED=false
WEBSITE_HWID_RESET_ENABLED=false
"
render_env "$ROOT/config/backend.env" root "$backend_env"

gateway_env="NODE_ENV=production
DEPLOYMENT_SECURITY_PROFILE=single-host-hardened
PORT=3000
REQUIRE_FILE_BACKED_SECRETS=true
RAGEAUTH_API_KEY_FILE=/run/rageauth-secrets/RAGEAUTH_API_KEY
RAGEAUTH_API_SECRET_FILE=/run/rageauth-secrets/RAGEAUTH_API_SECRET
RAGEAUTH_APPLICATION_ID=$APPLICATION_ID
RAGEAUTH_REQUEST_SIGNING_KEY_FILE=/run/rageauth-secrets/RAGEAUTH_REQUEST_SIGNING_KEY
RAGEAUTH_RESPONSE_SIGNING_KEY_FILE=/run/rageauth-secrets/RAGEAUTH_RESPONSE_SIGNING_KEY
RAGEAUTH_TLS_SPKI_SHA256_B64=$adapter_pin_a
RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64=$adapter_pin_b
RAGEAUTH_RESPONSE_SIGNATURE_WINDOW_SECONDS=30
RAGEAUTH_REQUEST_TIMEOUT_MS=8000
RAGEAUTH_MAX_RESPONSE_BYTES=65536
TRUSTED_PROXY_CIDRS=10.66.0.2/32
BACKEND_SESSION_SECRET_FILE=/run/rageauth-secrets/BACKEND_SESSION_SECRET
SESSION_ENCRYPTION_KEY_FILE=/run/rageauth-secrets/SESSION_ENCRYPTION_KEY
LOADER_GATEWAY_ADMIN_KEY_FILE=/run/rageauth-secrets/LOADER_GATEWAY_ADMIN_KEY
LOADER_GATEWAY_ADMIN_SIGNING_KEY_FILE=/run/rageauth-secrets/LOADER_GATEWAY_ADMIN_SIGNING_KEY
LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL=$approval_public
REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS=true
REQUIRE_SIGNED_ADMIN_REQUESTS=true
ADMIN_SIGNATURE_WINDOW_SECONDS=30
ADMIN_RATE_LIMIT=30
REDIS_URL_FILE=/run/rageauth-secrets/REDIS_URL
REDIS_CA_B64_FILE=/run/rageauth-secrets/REDIS_CA_B64
ALLOWED_LOADER_VERSIONS=$LOADER_VERSION
SESSION_TTL_SECONDS=300
MAX_CONCURRENT_SESSIONS_PER_USER=2
SESSION_PROOF_WINDOW_SECONDS=90
PRESENCE_HEARTBEAT_SECONDS=20
LOADER_MANIFEST_SIGNING_KEY_FILE=/run/rageauth-secrets/LOADER_MANIFEST_SIGNING_KEY
SECURITY_EVENTS_RETENTION=5000
SECURITY_AUDIT_LOG_REQUIRED=true
SECURITY_AUDIT_LOG_INCLUDE_IP=false
SECURITY_AUDIT_LOG_QUEUE_LIMIT=10000
SECURITY_AUDIT_LOG_MAX_BYTES=67108864
SECURITY_AUDIT_LOG_MAX_FILES=14
OPERATIONAL_AUDIT_ENABLED=true
OPERATIONAL_AUDIT_REQUESTS=true
OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS=false
REMOTE_AUDIT_REQUIRED=true
REMOTE_AUDIT_URL=https://audit-v2:3210/internal/audit/v1
REMOTE_AUDIT_SHARED_KEY_B64_FILE=/run/rageauth-secrets/REMOTE_AUDIT_SHARED_KEY_B64
REMOTE_AUDIT_SPKI_SHA256_B64=$audit_pin
REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64=$audit_pin_next
REMOTE_AUDIT_QUEUE_LIMIT=5000
REMOTE_AUDIT_BATCH_SIZE=50
REMOTE_AUDIT_TIMEOUT_MS=3000
LOG_MONITOR_HASH_KEY_FILE=/run/rageauth-secrets/LOG_MONITOR_HASH_KEY
LOG_MONITOR_INCLUDE_IP=false
GLOBAL_IP_RATE_LIMIT=5000
LOGIN_IP_RATE_LIMIT=12
LOGIN_HWID_RATE_LIMIT=5
LOADER_STATUS_RATE_LIMIT=120
SESSION_RATE_LIMIT=90
ARTIFACT_RATE_LIMIT=1200
V2_LOGIN_CHALLENGE_RATE_LIMIT=30
TRUSTED_CLIENT_MODE=off
REQUIRE_ENCRYPTED_SESSION_PAYLOADS=true
RECHECK_RAGEAUTH_ON_PROTECTED_ACTION=true
INTERNAL_SERVICE_REQUIRE_MTLS=true
INTERNAL_SERVICE_CLIENT_CERT_B64_FILE=/run/rageauth-secrets/INTERNAL_SERVICE_CLIENT_CERT_B64
INTERNAL_SERVICE_CLIENT_KEY_B64_FILE=/run/rageauth-secrets/INTERNAL_SERVICE_CLIENT_KEY_B64
INTERNAL_SERVICE_CA_B64_FILE=/run/rageauth-secrets/INTERNAL_SERVICE_CA_B64
V2_ENABLED=true
V2_LEGACY_IDENTITY_UPGRADE_ENABLED=false
LEGACY_PROTOCOL_ENABLED=false
V2_APPLICATION_ID=$APPLICATION_ID
V2_SIGNING_KEY_ID=$SIGNING_KEY_ID
V2_SIGNING_PROVIDER=remote
V2_SIGNING_PUBLIC_KEY_B64URL=$signing_public
V2_SIGNING_SERVICE_URL=https://signer-v2:3200/internal/signing/v1
V2_SIGNING_SERVICE_SHARED_KEY_B64_FILE=/run/rageauth-secrets/V2_SIGNING_SERVICE_SHARED_KEY_B64
V2_SIGNING_SERVICE_SPKI_SHA256_B64=$signer_pin
V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64=$signer_pin_next
V2_SIGNING_SERVICE_TIMEOUT_MS=3000
V2_DEVICE_ATTESTATION_MODE=off
V2_REJECT_SOFTWARE_DEVICE_KEYS=false
V2_HARDWARE_INVENTORY_MODE=optional
V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64_FILE=/run/rageauth-secrets/V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64
V2_HARDWARE_INVENTORY_RETENTION_SECONDS=2592000
V2_ARTIFACT_ID=loader-win64
V2_ARTIFACT_PATH=/opt/rageauth-v2/artifacts/loader.bin
V2_ARTIFACT_MAX_BYTES=268435456
V2_ARTIFACT_CHUNK_BYTES=131072
V2_ARTIFACT_DOWNLOAD_TTL_SECONDS=600
V2_ARTIFACT_TICKET_TTL_SECONDS=20
V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS=90
V2_LOGIN_CHALLENGE_TTL_SECONDS=30
V2_REQUIRE_FIRMWARE_ANCHOR=false
"

adapter_env="NODE_ENV=production
CORE_ADAPTER_REQUIRE_FILE_BACKED_SECRETS=true
CORE_ADAPTER_BIND_HOST=0.0.0.0
CORE_ADAPTER_PORT=3100
CORE_ADAPTER_HEALTH_PORT=3101
CORE_ADAPTER_MAX_IN_FLIGHT=64
CORE_ADAPTER_MAX_REQUEST_BYTES=65536
CORE_ADAPTER_MAX_RESPONSE_BYTES=65536
CORE_ADAPTER_REQUEST_TIMEOUT_MS=8000
CORE_ADAPTER_SIGNATURE_WINDOW_SECONDS=30
CORE_ADAPTER_INBOUND_API_KEY_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_INBOUND_API_KEY
CORE_ADAPTER_INBOUND_API_SECRET_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_INBOUND_API_SECRET
CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64
CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64
CORE_ADAPTER_SERVER_CERT_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_SERVER_CERT_B64
CORE_ADAPTER_SERVER_KEY_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_SERVER_KEY_B64
CORE_ADAPTER_CLIENT_CA_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_CLIENT_CA_B64
CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256=$gateway_client_fingerprint
CORE_ADAPTER_REDIS_URL_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_REDIS_URL
CORE_ADAPTER_REDIS_CA_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_REDIS_CA_B64
CORE_ADAPTER_REDIS_PREFIX=rageauth:v2:core-adapter
CORE_ADAPTER_SESSION_INDEX_KEY_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_SESSION_INDEX_KEY_B64
CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64
CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64
CORE_ADAPTER_SESSION_TTL_SECONDS=86400
CORE_ADAPTER_ROTATION_RECOVERY_TTL_SECONDS=900
CORE_ADAPTER_UPSTREAM_BASE_URL=https://core-bridge:3240/v2-control-api/integration/
CORE_ADAPTER_UPSTREAM_HEALTH_URL=https://core-bridge:3240/api/health
CORE_ADAPTER_UPSTREAM_HOST_HEADER=v2-core.internal
CORE_ADAPTER_UPSTREAM_API_KEY_FILE=/run/rageauth-v2-core-export/core-api-key
CORE_ADAPTER_UPSTREAM_API_SECRET_FILE=/run/rageauth-v2-core-export/core-api-secret
CORE_ADAPTER_UPSTREAM_REQUEST_SIGNING_KEY_B64_FILE=/run/rageauth-v2-core-export/core-request-signing-key-b64
CORE_ADAPTER_UPSTREAM_RESPONSE_SIGNING_KEY_B64_FILE=/run/rageauth-v2-core-export/core-response-signing-key-b64
CORE_ADAPTER_UPSTREAM_CA_B64_FILE=/run/rageauth-core-adapter-secrets/CORE_ADAPTER_UPSTREAM_CA_B64
CORE_ADAPTER_UPSTREAM_TLS_SPKI_SHA256_B64=$core_pin
CORE_ADAPTER_UPSTREAM_TLS_BACKUP_SPKI_SHA256_B64=$core_pin_next
"
render_env "$ROOT/config/core-adapter.env" root "$adapter_env"

signer_env="NODE_ENV=production
DEPLOYMENT_SECURITY_PROFILE=single-host-hardened
TRUST_SERVICE_ROLE=signer
TRUST_SERVICE_PORT=3200
TRUST_SERVICE_HEALTH_PORT=3201
TRUST_SERVICE_SIGNATURE_WINDOW_SECONDS=30
TRUST_SERVICE_MAX_IN_FLIGHT=32
TRUST_SERVICE_MAX_REQUESTS_PER_MINUTE=6000
TRUST_SERVICE_SERVER_CERT_PEM_FILE=/run/rageauth-signer-secrets/TRUST_SERVICE_SERVER_CERT_PEM
TRUST_SERVICE_SERVER_KEY_PEM_FILE=/run/rageauth-signer-secrets/TRUST_SERVICE_SERVER_KEY_PEM
TRUST_SERVICE_CLIENT_CA_PEM_FILE=/run/rageauth-signer-secrets/TRUST_SERVICE_CLIENT_CA_PEM
TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256=$gateway_client_fingerprint
TRUST_SERVICE_SHARED_KEY_B64_FILE=/run/rageauth-signer-secrets/TRUST_SERVICE_SHARED_KEY_B64
TRUST_SERVICE_REDIS_URL_FILE=/run/rageauth-signer-secrets/TRUST_SERVICE_REDIS_URL
TRUST_SERVICE_REDIS_CA_PEM_FILE=/run/rageauth-signer-secrets/TRUST_SERVICE_REDIS_CA_PEM
TRUST_SERVICE_REDIS_PREFIX=rageauth:v2:trust:signer
TRUST_SIGNING_KEY_ID=$SIGNING_KEY_ID
TRUST_SIGNING_APPLICATION_ID=$APPLICATION_ID
TRUST_SIGNING_PRIVATE_KEY_PEM_FILE=/run/rageauth-signer-secrets/TRUST_SIGNING_PRIVATE_KEY_PEM
TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE_FILE=/run/rageauth-signer-secrets/TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE
"
render_env "$ROOT/config/signer.env" root "$signer_env"

audit_env="NODE_ENV=production
DEPLOYMENT_SECURITY_PROFILE=single-host-hardened
TRUST_SERVICE_ROLE=audit
TRUST_SERVICE_PORT=3210
TRUST_SERVICE_HEALTH_PORT=3211
TRUST_SERVICE_SIGNATURE_WINDOW_SECONDS=30
TRUST_SERVICE_MAX_IN_FLIGHT=32
TRUST_SERVICE_MAX_REQUESTS_PER_MINUTE=2400
TRUST_SERVICE_SERVER_CERT_PEM_FILE=/run/rageauth-audit-secrets/TRUST_SERVICE_SERVER_CERT_PEM
TRUST_SERVICE_SERVER_KEY_PEM_FILE=/run/rageauth-audit-secrets/TRUST_SERVICE_SERVER_KEY_PEM
TRUST_SERVICE_CLIENT_CA_PEM_FILE=/run/rageauth-audit-secrets/TRUST_SERVICE_CLIENT_CA_PEM
TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256=$gateway_client_fingerprint
TRUST_SERVICE_SHARED_KEY_B64_FILE=/run/rageauth-audit-secrets/TRUST_SERVICE_SHARED_KEY_B64
TRUST_SERVICE_REDIS_URL_FILE=/run/rageauth-audit-secrets/TRUST_SERVICE_REDIS_URL
TRUST_SERVICE_REDIS_CA_PEM_FILE=/run/rageauth-audit-secrets/TRUST_SERVICE_REDIS_CA_PEM
TRUST_SERVICE_REDIS_PREFIX=rageauth:v2:trust:audit
TRUST_AUDIT_LOG_PATH=/var/lib/rageauth-v2-audit/security-chain.jsonl
TRUST_AUDIT_CHAIN_KEY_B64_FILE=/run/rageauth-audit-secrets/TRUST_AUDIT_CHAIN_KEY_B64
TRUST_AUDIT_RECORD_KEY_FILE=/run/rageauth-audit-secrets/TRUST_AUDIT_RECORD_KEY
TRUST_AUDIT_MAX_BYTES=536870912
"
render_env "$ROOT/config/audit.env" root "$audit_env"

if [ -z "$ARTIFACT_SOURCE" ]; then
    public_config="RAGEAUTH_V2_BASE_URL=https://91.208.206.112:8444/v2-loader-gateway
RAGEAUTH_V2_GATEWAY_URL=https://91.208.206.112:8444/v2-loader-gateway
RAGEAUTH_V2_APPLICATION_ID=$APPLICATION_ID
RAGEAUTH_V2_LOADER_VERSION=$LOADER_VERSION
RAGEAUTH_V2_SIGNING_KEY_ID=$SIGNING_KEY_ID
RAGEAUTH_V2_SERVER_PUBLIC_KEY=$signing_public
RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID=$STANDBY_SIGNING_KEY_ID
RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY=$standby_signing_public
RAGEAUTH_V2_TLS_SPKI_PIN=sha256//$edge_pin;sha256//$edge_pin_next
RAGEAUTH_V2_TLS_CA_CERT_FILE=v2-public-edge-ca.pem
"
    write_text root root 0444 "$ROOT/public-sdk-config.env" "$public_config"
    printf 'RageAuth V2 isolated identity and secrets are ready. Stage the final loader artifact and rerun provisioning.\n'
    printf 'Application ID: %s\n' "$APPLICATION_ID"
    exit 0
fi

assert_regular_file "$ARTIFACT_SOURCE"
artifact_bytes="$(wc -c <"$ARTIFACT_SOURCE" | tr -d ' ')"
[ "$artifact_bytes" -ge 1024 ] && [ "$artifact_bytes" -le 268435456 ] ||
    fail "Loader artifact size is outside the accepted range"
copy_exact 10001 10001 0444 "$ARTIFACT_SOURCE" "$ROOT/artifacts/loader.bin"
artifact_hash="$(sha256sum "$ROOT/artifacts/loader.bin" | awk '{print $1}')"
gateway_env="$gateway_env
V2_ARTIFACT_SHA256=$artifact_hash
"
render_env "$ROOT/config/gateway.env" root "$gateway_env"

public_config="RAGEAUTH_V2_BASE_URL=https://91.208.206.112:8444/v2-loader-gateway
RAGEAUTH_V2_GATEWAY_URL=https://91.208.206.112:8444/v2-loader-gateway
RAGEAUTH_V2_APPLICATION_ID=$APPLICATION_ID
RAGEAUTH_V2_LOADER_VERSION=$LOADER_VERSION
RAGEAUTH_V2_SIGNING_KEY_ID=$SIGNING_KEY_ID
RAGEAUTH_V2_SERVER_PUBLIC_KEY=$signing_public
RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID=$STANDBY_SIGNING_KEY_ID
RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY=$standby_signing_public
RAGEAUTH_V2_TLS_SPKI_PIN=sha256//$edge_pin;sha256//$edge_pin_next
RAGEAUTH_V2_TLS_CA_CERT_FILE=v2-public-edge-ca.pem
RAGEAUTH_V2_ARTIFACT_SHA256=$artifact_hash
"
write_text root root 0444 "$ROOT/public-sdk-config.env" "$public_config"

compose_env="V2_RC6_GATEWAY_IMAGE=$GATEWAY_IMAGE
V2_RC6_BACKEND_IMAGE=$BACKEND_IMAGE
V2_RC6_FRONTEND_IMAGE=$FRONTEND_IMAGE
V2_RC6_POSTGRES_IMAGE=$POSTGRES_IMAGE
V2_RC6_REDIS_IMAGE=$REDIS_IMAGE
V2_RC6_NGINX_IMAGE=$NGINX_IMAGE
V2_RC6_RELEASE_ROOT=$RELEASE_ROOT
V2_RC6_BACKEND_ENV_FILE=$ROOT/config/backend.env
V2_RC6_GATEWAY_ENV_FILE=$ROOT/config/gateway.env
V2_RC6_CORE_ADAPTER_ENV_FILE=$ROOT/config/core-adapter.env
V2_RC6_SIGNER_ENV_FILE=$ROOT/config/signer.env
V2_RC6_AUDIT_ENV_FILE=$ROOT/config/audit.env
V2_RC6_CONTROL_SECRET_ROOT=$ROOT/secrets/control
V2_RC6_FRONTEND_SECRET_ROOT=$ROOT/secrets/frontend
V2_RC6_GATEWAY_SECRET_ROOT=$ROOT/secrets/gateway
V2_RC6_CORE_ADAPTER_A_SECRET_ROOT=$ROOT/secrets/core-adapter-a
V2_RC6_CORE_ADAPTER_B_SECRET_ROOT=$ROOT/secrets/core-adapter-b
V2_RC6_SIGNER_SECRET_ROOT=$ROOT/secrets/signer
V2_RC6_AUDIT_SECRET_ROOT=$ROOT/secrets/audit
V2_RC6_CORE_BRIDGE_SECRET_ROOT=$ROOT/secrets/core-bridge
V2_RC6_ADMIN_BRIDGE_SECRET_ROOT=$ROOT/secrets/admin-bridge
V2_RC6_PUBLIC_EDGE_SECRET_ROOT=$ROOT/secrets/public-edge
V2_RC6_POSTGRES_CONFIG_ROOT=$ROOT/postgres/config
V2_RC6_POSTGRES_DATA_ROOT=$ROOT/postgres/data
V2_RC6_RUNTIME_REDIS_CONFIG_ROOT=$ROOT/redis/runtime/config
V2_RC6_RUNTIME_REDIS_DATA_ROOT=$ROOT/redis/runtime/data
V2_RC6_CONTROL_REDIS_CONFIG_ROOT=$ROOT/redis/control/config
V2_RC6_CONTROL_REDIS_DATA_ROOT=$ROOT/redis/control/data
V2_RC6_CONTROL_STORAGE_ROOT=$ROOT/storage
V2_RC6_CORE_EXPORT_ROOT=$ROOT/storage/core-export
V2_RC6_CONTROL_LOG_ROOT=$ROOT/logs/control
V2_RC6_GATEWAY_A_LOG_ROOT=$ROOT/logs/gateway-a
V2_RC6_GATEWAY_B_LOG_ROOT=$ROOT/logs/gateway-b
V2_RC6_AUDIT_DATA_ROOT=$ROOT/audit-data
V2_RC6_ARTIFACT_ROOT=$ROOT/artifacts
V2_RC6_PORTAL_EDGE_CONFIG=$ROOT/isolated-portal-edge-nginx.conf
V2_RC6_PUBLIC_EDGE_CONFIG=$ROOT/isolated-public-edge-nginx.conf
V2_RC6_CORE_BRIDGE_CONFIG=$ROOT/isolated-core-bridge-nginx.conf
V2_RC6_ADMIN_BRIDGE_CONFIG=$ROOT/isolated-admin-bridge-nginx.conf
V2_RC6_PUBLIC_NETWORK=rageauth-v2-isolated-public
V2_RC6_CONTROL_NETWORK=rageauth-v2-isolated-control
V2_RC6_DATA_NETWORK=rageauth-v2-isolated-data
V2_RC6_RUNTIME_DATA_NETWORK=rageauth-v2-isolated-runtime-data
V2_RC6_GATEWAY_CORE_NETWORK=rageauth-v2-isolated-gateway-core
V2_RC6_TRUST_NETWORK=rageauth-v2-isolated-trust
V2_RC6_ADMIN_NETWORK=rageauth-v2-isolated-admin
V2_RC6_UPSTREAM_NETWORK=rageauth-v2-isolated-upstream
V2_RC6_EGRESS_NETWORK=rageauth-v2-isolated-egress
V2_RC6_HOST_EDGE_NETWORK=rageauth-v2-isolated-host-edge
"
write_text root root 0400 "$ROOT/.env.compose" "$compose_env"
write_text root root 0444 "$ROOT/.selected-release-id" "$release_id\n"
write_text root root 0444 "$ROOT/.provisioned" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')\n"
printf 'RageAuth V2 isolated provisioning completed.\n'
printf 'Application ID: %s\n' "$APPLICATION_ID"
