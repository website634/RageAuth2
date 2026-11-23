#!/bin/sh
set -eu
umask 077

PRIMARY_ROOT="${V2_RC6_ROOT:-/opt/rageauth-v2-isolated}"
COD_ROOT="${V2_COD_ROOT:-$PRIMARY_ROOT/applications/call-of-duty}"
SCRIPT_ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
APPLICATION_ID="233c615d-3697-46d2-aef4-3d4a90c8483e"
APPLICATION_NAME="Call of Duty"
SIGNING_KEY_ID="${V2_COD_SIGNING_KEY_ID:-cod-v2-20260802}"
STANDBY_SIGNING_KEY_ID="${V2_COD_STANDBY_SIGNING_KEY_ID:-cod-v2-20260802-next}"
PUBLIC_GATEWAY_URL="${V2_COD_PUBLIC_GATEWAY_URL:-https://api.ragebyte.xyz/v2-cod-loader-gateway}"
PUBLIC_TLS_SPKI_PIN="${V2_COD_PUBLIC_TLS_SPKI_PIN:-sha256//G5VC9j2YiTUp3Gz1GVJ47yucDZCJtt/dryAk0iU10n4=;sha256//ELfnA5719Qfxlt7gcVphLEmzkeAZxJ+BnfL+bWaMPjE=}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command is missing: $1"
}

assert_regular_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail "Expected a regular file: $1"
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

copy_replace() {
    owner="$1"
    group="$2"
    mode="$3"
    source="$4"
    target="$5"
    assert_regular_file "$source"
    [ ! -L "$target" ] || fail "Refusing to replace a symbolic link: $target"
    temporary="$target.tmp.$$"
    cp --no-dereference "$source" "$temporary"
    chown "$owner:$group" "$temporary"
    chmod "$mode" "$temporary"
    mv -f "$temporary" "$target"
}

env_value() {
    key="$1"
    file="$2"
    [ "$(grep -c "^$key=" "$file" || true)" -eq 1 ] ||
        fail "Environment assignment is missing or duplicated: $key"
    awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); exit }' "$file"
}

set_env() {
    path="$1"
    key="$2"
    value="$3"
    temporary="$path.set.$$"
    if ! awk -v key="$key" -v value="$value" '
        BEGIN { prefix = key "=" }
        index($0, prefix) == 1 {
            found++
            if (found > 1) exit 41
            print prefix value
            next
        }
        { print }
        END { if (found != 1) exit 42 }
    ' "$path" >"$temporary"; then
        rm -f "$temporary"
        fail "Could not set required environment assignment: $key"
    fi
    chown root:root "$temporary"
    chmod 0400 "$temporary"
    mv -f "$temporary" "$path"
}

ensure_env() {
    path="$1"
    key="$2"
    value="$3"
    count="$(grep -c "^$key=" "$path" || true)"
    [ "$count" -le 1 ] || fail "Environment assignment is duplicated: $key"
    if [ "$count" -eq 1 ]; then
        set_env "$path" "$key" "$value"
        return
    fi
    temporary="$path.append.$$"
    cp --no-dereference "$path" "$temporary"
    printf '%s=%s\n' "$key" "$value" >>"$temporary"
    chown root:root "$temporary"
    chmod 0400 "$temporary"
    mv -f "$temporary" "$path"
}

ensure_hex() {
    path="$1"
    bytes="$2"
    if [ ! -e "$path" ]; then
        write_text root root 0400 "$path" "$(openssl rand -hex "$bytes")"
    fi
    assert_regular_file "$path"
    characters=$((bytes * 2))
    [ "$(wc -c <"$path" | tr -d ' ')" -eq "$characters" ] &&
        grep -Eq "^[0-9a-f]{$characters}$" "$path" ||
        fail "Stored hexadecimal secret is invalid: $path"
    chmod 0400 "$path"
}

ensure_b64() {
    path="$1"
    bytes="$2"
    if [ ! -e "$path" ]; then
        write_text root root 0400 "$path" \
            "$(openssl rand -base64 "$bytes" | tr -d '\n')"
    fi
    assert_regular_file "$path"
    decoded="$(mktemp /run/rageauth-v2-cod-secret.XXXXXX)"
    if ! openssl base64 -A -d -in "$path" -out "$decoded" 2>/dev/null; then
        rm -f "$decoded"
        fail "Stored Base64 secret is invalid: $path"
    fi
    [ "$(wc -c <"$decoded" | tr -d ' ')" -eq "$bytes" ] || {
        rm -f "$decoded"
        fail "Stored Base64 secret has an invalid length: $path"
    }
    rm -f "$decoded"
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

generate_certificate() {
    name="$1"
    common_name="$2"
    usage="$3"
    sans="$4"
    key="$COD_ROOT/offline/pki/$name.key"
    certificate="$COD_ROOT/offline/pki/$name.pem"
    request="$COD_ROOT/offline/pki/$name.csr.$$"
    extensions="$COD_ROOT/offline/pki/$name.ext.$$"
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
        -CA "$PRIMARY_ROOT/offline/pki/ca.pem" \
        -CAkey "$PRIMARY_ROOT/offline/pki/ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$extensions" \
        -out "$certificate"
    rm -f "$request" "$extensions"
    chmod 0400 "$key"
    chmod 0444 "$certificate"
}

validate_certificate() {
    name="$1"
    key="$COD_ROOT/offline/pki/$name.key"
    certificate="$COD_ROOT/offline/pki/$name.pem"
    openssl verify -CAfile "$PRIMARY_ROOT/offline/pki/ca.pem" \
        "$certificate" >/dev/null 2>&1 || fail "Certificate validation failed: $name"
    certificate_key="$({ openssl x509 -in "$certificate" -pubkey -noout |
        openssl pkey -pubin -outform DER; } 2>/dev/null | sha256sum | awk '{print $1}')"
    private_key="$({ openssl pkey -in "$key" -pubout -outform DER; } 2>/dev/null |
        sha256sum | awk '{print $1}')"
    [ -n "$certificate_key" ] && [ "$certificate_key" = "$private_key" ] ||
        fail "Certificate and private key do not match: $name"
}

ensure_encrypted_ed25519() {
    name="$1"
    key="$COD_ROOT/offline/$name-private.pem"
    passphrase="$COD_ROOT/offline/$name-passphrase"
    if [ ! -e "$key" ] && [ ! -e "$passphrase" ]; then
        ensure_hex "$passphrase" 32
        openssl genpkey -algorithm ED25519 -aes-256-cbc \
            -pass "file:$passphrase" -out "$key"
    fi
    assert_regular_file "$key"
    ensure_hex "$passphrase" 32
    openssl pkey -in "$key" -passin "file:$passphrase" -noout >/dev/null 2>&1 ||
        fail "Encrypted Ed25519 key cannot be opened: $name"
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

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
case "$PRIMARY_ROOT" in
    /opt/rageauth-v2-isolated|/opt/rageauth-v2-isolated-*) ;;
    *) fail "Primary V2 root is invalid" ;;
esac
case "$COD_ROOT" in
    "$PRIMARY_ROOT"/applications/call-of-duty) ;;
    *) fail "Call of Duty V2 root is invalid" ;;
esac
for command in awk cat chmod chown cmp cp date docker grep id install mktemp mv openssl python3 rm sha256sum tail tr wc; do
    require_command "$command"
done
for path in \
    "$PRIMARY_ROOT/.env.compose" \
    "$PRIMARY_ROOT/config/backend.env" \
    "$PRIMARY_ROOT/config/gateway.env" \
    "$PRIMARY_ROOT/config/core-adapter.env" \
    "$PRIMARY_ROOT/config/signer.env" \
    "$PRIMARY_ROOT/config/audit.env" \
    "$PRIMARY_ROOT/offline/pki/ca.pem" \
    "$PRIMARY_ROOT/offline/pki/ca.key" \
    "$PRIMARY_ROOT/storage/additional-applications.json" \
    "$PRIMARY_ROOT/artifacts/loader.bin" \
    "$PRIMARY_ROOT/public-sdk-config.env" \
    "$SCRIPT_ROOT/isrg-root-x1.pem"
do
    assert_regular_file "$path"
done

for directory in \
    identity config offline offline/pki pki \
    secrets secrets/control secrets/gateway secrets/core-adapter-a secrets/core-adapter-b \
    secrets/signer secrets/audit secrets/admin-bridge \
    redis redis/runtime redis/runtime/config redis/runtime/data \
    storage storage/core-export logs logs/control logs/gateway-a logs/gateway-b \
    audit-data artifacts
do
    install -d -m 0700 -o root -g root "$COD_ROOT/$directory"
done
install -d -m 0700 -o 10001 -g 10001 \
    "$COD_ROOT/storage/core-export" "$COD_ROOT/logs/control" \
    "$COD_ROOT/logs/gateway-a" "$COD_ROOT/logs/gateway-b" \
    "$COD_ROOT/audit-data" "$COD_ROOT/artifacts"
for directory in control gateway core-adapter-a core-adapter-b signer audit; do
    chown 10001:10001 "$COD_ROOT/secrets/$directory"
done
chown 101:101 "$COD_ROOT/secrets/admin-bridge"
chown 999:1000 "$COD_ROOT/redis/runtime/config" "$COD_ROOT/redis/runtime/data"

copy_replace root root 0444 "$SCRIPT_ROOT/docker-compose.v2-cod.yml" \
    "$COD_ROOT/docker-compose.v2-cod.yml"
copy_replace root root 0444 "$SCRIPT_ROOT/isolated-admin-bridge-cod-nginx.conf" \
    "$COD_ROOT/isolated-admin-bridge-cod-nginx.conf"
copy_replace root root 0500 "$SCRIPT_ROOT/deploy-v2-cod.sh" \
    "$COD_ROOT/deploy-v2-cod.sh"
copy_replace root root 0500 "$SCRIPT_ROOT/activate-v2-cod-domain-route.sh" \
    "$COD_ROOT/activate-v2-cod-domain-route.sh"

if [ -e "$COD_ROOT/identity/application-id" ]; then
    assert_regular_file "$COD_ROOT/identity/application-id"
    [ "$(cat "$COD_ROOT/identity/application-id")" = "$APPLICATION_ID" ] ||
        fail "Stored Call of Duty application identity differs"
else
    write_text root root 0400 "$COD_ROOT/identity/application-id" "$APPLICATION_ID"
fi
manifest="$PRIMARY_ROOT/storage/additional-applications.json"
python3 - "$manifest" "$APPLICATION_ID" "$APPLICATION_NAME" <<'PY'
import json
import os
import stat
import sys
from pathlib import Path

path = Path(sys.argv[1])
application_id = sys.argv[2]
application_name = sys.argv[3]
details = path.lstat()
if not stat.S_ISREG(details.st_mode) or details.st_mode & 0o022:
    raise SystemExit("additional application manifest is unsafe")
value = json.loads(path.read_text(encoding="utf-8"))
if not isinstance(value, dict) or set(value) != {"version", "applications"}:
    raise SystemExit("additional application manifest schema is invalid")
if value["version"] != 1 or not isinstance(value["applications"], list):
    raise SystemExit("additional application manifest version is invalid")
entries = value["applications"]
matching = [entry for entry in entries if isinstance(entry, dict) and entry.get("id") == application_id]
if matching:
    if matching != [{"id": application_id, "name": application_name}]:
        raise SystemExit("stored Call of Duty application identity differs")
else:
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"id", "name"}:
            raise SystemExit("additional application entry schema is invalid")
        if entry["name"].casefold() == application_name.casefold():
            raise SystemExit("Call of Duty application name is already assigned")
    entries.append({"id": application_id, "name": application_name})
temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
temporary.write_text(json.dumps(value, separators=(",", ":"), sort_keys=True), encoding="utf-8")
os.chmod(temporary, 0o400)
os.replace(temporary, path)
PY
chown 10001:10001 "$manifest"
chmod 0400 "$manifest"
ensure_env "$PRIMARY_ROOT/config/backend.env" V2_ADDITIONAL_APPLICATIONS_FILE \
    /var/lib/rageauth-v2/additional-applications.json
set_env "$PRIMARY_ROOT/config/backend.env" LICENSE_GATE_ALLOWED_APPLICATION_IDS \
    "$APPLICATION_ID"

for specification in \
    'redis-runtime-cod|redis-runtime-v2-cod|serverAuth|DNS:redis-runtime-v2-cod' \
    'gateway-client-cod|gateway-v2-cod|clientAuth|DNS:gateway-v2-cod' \
    'core-adapter-cod-a|core-adapter-cod-a|serverAuth|DNS:core-adapter-cod-a' \
    'core-adapter-cod-b|core-adapter-cod-b|serverAuth|DNS:core-adapter-cod-b' \
    'admin-bridge-cod|admin-bridge-cod|serverAuth|DNS:admin-bridge-cod' \
    'admin-bridge-cod-next|admin-bridge-cod|serverAuth|DNS:admin-bridge-cod' \
    'admin-client-cod|rageauth-v2-cod-control|clientAuth|DNS:rageauth-v2-cod-control' \
    'signer-cod|signer-v2-cod|serverAuth|DNS:signer-v2-cod' \
    'signer-cod-next|signer-v2-cod|serverAuth|DNS:signer-v2-cod' \
    'audit-cod|audit-v2-cod|serverAuth|DNS:audit-v2-cod' \
    'audit-cod-next|audit-v2-cod|serverAuth|DNS:audit-v2-cod'
do
    old_ifs="$IFS"
    IFS='|'
    set -- $specification
    IFS="$old_ifs"
    generate_certificate "$1" "$2" "$3" "$4"
    validate_certificate "$1"
done

ensure_encrypted_ed25519 cod-v2-signing
ensure_encrypted_ed25519 cod-v2-signing-standby
ensure_encrypted_ed25519 cod-admin-approval
ed25519_public_raw "$COD_ROOT/offline/cod-v2-signing-private.pem" \
    "$COD_ROOT/offline/cod-v2-signing-passphrase" \
    "$COD_ROOT/pki/v2-signing-public.raw"
ed25519_public_raw "$COD_ROOT/offline/cod-v2-signing-standby-private.pem" \
    "$COD_ROOT/offline/cod-v2-signing-standby-passphrase" \
    "$COD_ROOT/pki/v2-signing-standby-public.raw"
ed25519_public_raw "$COD_ROOT/offline/cod-admin-approval-private.pem" \
    "$COD_ROOT/offline/cod-admin-approval-passphrase" \
    "$COD_ROOT/pki/admin-approval-public.raw"

for name in \
    gateway-redis adapter-redis signer-redis audit-redis health-redis \
    gateway-api-key gateway-api-secret backend-session admin-api-key \
    admin-signing-key manifest-signing-key audit-record-key
do
    ensure_hex "$COD_ROOT/offline/$name" 48
done
for name in \
    gateway-request-signing gateway-response-signing session-encryption \
    signing-service-shared remote-audit-shared inventory-encryption \
    adapter-session-index adapter-session-encryption adapter-session-signing \
    audit-chain
do
    ensure_b64 "$COD_ROOT/offline/$name" 32
done

ca="$PRIMARY_ROOT/offline/pki/ca.pem"
gateway="$COD_ROOT/secrets/gateway"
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
    copy_replace 10001 10001 0400 "$COD_ROOT/offline/${mapping%%:*}" \
        "$gateway/${mapping#*:}"
done
write_text 10001 10001 0400 "$gateway/REDIS_URL" \
    "rediss://gateway:$(cat "$COD_ROOT/offline/gateway-redis")@redis-runtime-v2-cod:6379"
write_text 10001 10001 0400 "$gateway/REDIS_CA_B64" "$(base64_file "$ca")"
write_text 10001 10001 0400 "$gateway/INTERNAL_SERVICE_CLIENT_CERT_B64" \
    "$(base64_file "$COD_ROOT/offline/pki/gateway-client-cod.pem")"
write_text 10001 10001 0400 "$gateway/INTERNAL_SERVICE_CLIENT_KEY_B64" \
    "$(base64_file "$COD_ROOT/offline/pki/gateway-client-cod.key")"
write_text 10001 10001 0400 "$gateway/INTERNAL_SERVICE_CA_B64" "$(base64_file "$ca")"

for replica in a b; do
    adapter="$COD_ROOT/secrets/core-adapter-$replica"
    for mapping in \
        'gateway-api-key:CORE_ADAPTER_INBOUND_API_KEY' \
        'gateway-api-secret:CORE_ADAPTER_INBOUND_API_SECRET' \
        'gateway-request-signing:CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64' \
        'gateway-response-signing:CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64' \
        'adapter-session-index:CORE_ADAPTER_SESSION_INDEX_KEY_B64' \
        'adapter-session-encryption:CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64' \
        'adapter-session-signing:CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64'
    do
        copy_replace 10001 10001 0400 "$COD_ROOT/offline/${mapping%%:*}" \
            "$adapter/${mapping#*:}"
    done
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_SERVER_CERT_B64" \
        "$(base64_file "$COD_ROOT/offline/pki/core-adapter-cod-$replica.pem")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_SERVER_KEY_B64" \
        "$(base64_file "$COD_ROOT/offline/pki/core-adapter-cod-$replica.key")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_CLIENT_CA_B64" "$(base64_file "$ca")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_REDIS_URL" \
        "rediss://adapter:$(cat "$COD_ROOT/offline/adapter-redis")@redis-runtime-v2-cod:6379"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_REDIS_CA_B64" "$(base64_file "$ca")"
    write_text 10001 10001 0400 "$adapter/CORE_ADAPTER_UPSTREAM_CA_B64" "$(base64_file "$ca")"
done

signer="$COD_ROOT/secrets/signer"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/pki/signer-cod.pem" \
    "$signer/TRUST_SERVICE_SERVER_CERT_PEM"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/pki/signer-cod.key" \
    "$signer/TRUST_SERVICE_SERVER_KEY_PEM"
copy_replace 10001 10001 0400 "$ca" "$signer/TRUST_SERVICE_CLIENT_CA_PEM"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/signing-service-shared" \
    "$signer/TRUST_SERVICE_SHARED_KEY_B64"
write_text 10001 10001 0400 "$signer/TRUST_SERVICE_REDIS_URL" \
    "rediss://signer:$(cat "$COD_ROOT/offline/signer-redis")@redis-runtime-v2-cod:6379"
copy_replace 10001 10001 0400 "$ca" "$signer/TRUST_SERVICE_REDIS_CA_PEM"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/cod-v2-signing-private.pem" \
    "$signer/TRUST_SIGNING_PRIVATE_KEY_PEM"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/cod-v2-signing-passphrase" \
    "$signer/TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE"

audit="$COD_ROOT/secrets/audit"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/pki/audit-cod.pem" \
    "$audit/TRUST_SERVICE_SERVER_CERT_PEM"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/pki/audit-cod.key" \
    "$audit/TRUST_SERVICE_SERVER_KEY_PEM"
copy_replace 10001 10001 0400 "$ca" "$audit/TRUST_SERVICE_CLIENT_CA_PEM"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/remote-audit-shared" \
    "$audit/TRUST_SERVICE_SHARED_KEY_B64"
write_text 10001 10001 0400 "$audit/TRUST_SERVICE_REDIS_URL" \
    "rediss://audit:$(cat "$COD_ROOT/offline/audit-redis")@redis-runtime-v2-cod:6379"
copy_replace 10001 10001 0400 "$ca" "$audit/TRUST_SERVICE_REDIS_CA_PEM"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/audit-chain" \
    "$audit/TRUST_AUDIT_CHAIN_KEY_B64"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/audit-record-key" \
    "$audit/TRUST_AUDIT_RECORD_KEY"

admin_bridge="$COD_ROOT/secrets/admin-bridge"
copy_replace 101 101 0400 "$COD_ROOT/offline/pki/admin-bridge-cod.pem" \
    "$admin_bridge/server.pem"
copy_replace 101 101 0400 "$COD_ROOT/offline/pki/admin-bridge-cod.key" \
    "$admin_bridge/server.key"
copy_replace 101 101 0400 "$ca" "$admin_bridge/client-ca.pem"

control_cod="$COD_ROOT/secrets/control"
scoped_admins="$control_cod/scoped-admin-accounts.json"
if [ ! -e "$scoped_admins" ]; then
    write_text 10001 10001 0400 "$scoped_admins" \
        '{"version":1,"administrators":[]}'
fi
assert_regular_file "$scoped_admins"
chown 10001:10001 "$scoped_admins"
chmod 0400 "$scoped_admins"
copy_replace 10001 10001 0400 "$ca" "$control_cod/internal-ca.pem"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/pki/admin-client-cod.pem" \
    "$control_cod/admin-gateway-client.pem"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/pki/admin-client-cod.key" \
    "$control_cod/admin-gateway-client.key"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/admin-api-key" \
    "$control_cod/gateway-admin-key"
copy_replace 10001 10001 0400 "$COD_ROOT/offline/admin-signing-key" \
    "$control_cod/gateway-admin-signing-key"
approval_plain="$control_cod/gateway-admin-approval-private.pem"
temporary="$approval_plain.tmp.$$"
openssl pkey -in "$COD_ROOT/offline/cod-admin-approval-private.pem" \
    -passin "file:$COD_ROOT/offline/cod-admin-approval-passphrase" -out "$temporary"
chown 10001:10001 "$temporary"
chmod 0400 "$temporary"
mv -f "$temporary" "$approval_plain"

redis_config="$COD_ROOT/redis/runtime/config"
copy_replace 999 1000 0400 "$COD_ROOT/offline/pki/redis-runtime-cod.pem" \
    "$redis_config/server.pem"
copy_replace 999 1000 0400 "$COD_ROOT/offline/pki/redis-runtime-cod.key" \
    "$redis_config/server.key"
copy_replace 999 1000 0400 "$ca" "$redis_config/ca.pem"
copy_replace 999 1000 0400 "$COD_ROOT/offline/health-redis" \
    "$redis_config/health-password"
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
write_text 999 1000 0400 "$redis_config/users.acl" "user default off
user gateway on >$(cat "$COD_ROOT/offline/gateway-redis") resetkeys ~rageauth:loader-gateway:* ~rageauth:v2:login-challenge:* ~rageauth:v2:device-binding:* ~rageauth:v2:device-continuity:* ~rageauth:v2:device-operation:* ~rageauth:v2:artifact-* ~rageauth:v2:maintenance-restart:* ~rageauth:monitoring:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user adapter on >$(cat "$COD_ROOT/offline/adapter-redis") resetkeys ~rageauth:v2:cod:core-adapter:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user signer on >$(cat "$COD_ROOT/offline/signer-redis") resetkeys ~rageauth:v2:cod:trust:signer:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user audit on >$(cat "$COD_ROOT/offline/audit-redis") resetkeys ~rageauth:v2:cod:trust:audit:* +@all -acl -config -debug -flushall -flushdb -migrate -module -replicaof -save -select -shutdown -slaveof
user health on >$(cat "$COD_ROOT/offline/health-redis") resetkeys +ping
"

artifact_source="${V2_COD_ARTIFACT_SOURCE:-$PRIMARY_ROOT/artifacts/loader.bin}"
assert_regular_file "$artifact_source"
copy_replace 10001 10001 0444 "$artifact_source" "$COD_ROOT/artifacts/loader.bin"
artifact_hash="$(sha256sum "$COD_ROOT/artifacts/loader.bin" | awk '{print $1}')"

gateway_client_fingerprint="$(cert_fingerprint "$COD_ROOT/offline/pki/gateway-client-cod.pem")"
adapter_pin_a="$(spki_pin "$COD_ROOT/offline/pki/core-adapter-cod-a.pem")"
adapter_pin_b="$(spki_pin "$COD_ROOT/offline/pki/core-adapter-cod-b.pem")"
admin_pin="$(spki_pin "$COD_ROOT/offline/pki/admin-bridge-cod.pem")"
admin_pin_next="$(spki_pin "$COD_ROOT/offline/pki/admin-bridge-cod-next.pem")"
signer_pin="$(spki_pin "$COD_ROOT/offline/pki/signer-cod.pem")"
signer_pin_next="$(spki_pin "$COD_ROOT/offline/pki/signer-cod-next.pem")"
audit_pin="$(spki_pin "$COD_ROOT/offline/pki/audit-cod.pem")"
audit_pin_next="$(spki_pin "$COD_ROOT/offline/pki/audit-cod-next.pem")"
approval_public="$(base64url_file "$COD_ROOT/pki/admin-approval-public.raw")"
signing_public="$(base64url_file "$COD_ROOT/pki/v2-signing-public.raw")"
standby_signing_public="$(base64url_file "$COD_ROOT/pki/v2-signing-standby-public.raw")"

copy_replace root root 0400 "$PRIMARY_ROOT/config/backend.env" "$COD_ROOT/config/backend.env"
for assignment in \
    "PROJECT_NAME:RageAuth V2 Call of Duty" \
    "V2_APPLICATION_ID:$APPLICATION_ID" \
    "V2_APPLICATION_NAME:$APPLICATION_NAME" \
    "V2_LICENSE_HARD_RESET_ENABLED:true" \
    "V2_GATEWAY_ADMIN_BASE_URL:https://admin-bridge-cod:3443/admin" \
    "V2_GATEWAY_ADMIN_KEY_FILE:/run/rageauth-v2-cod-control-secrets/gateway-admin-key" \
    "V2_GATEWAY_ADMIN_SIGNING_KEY_FILE:/run/rageauth-v2-cod-control-secrets/gateway-admin-signing-key" \
    "V2_GATEWAY_ADMIN_CA_FILE:/run/rageauth-v2-cod-control-secrets/internal-ca.pem" \
    "V2_GATEWAY_ADMIN_CLIENT_CERT_FILE:/run/rageauth-v2-cod-control-secrets/admin-gateway-client.pem" \
    "V2_GATEWAY_ADMIN_CLIENT_KEY_FILE:/run/rageauth-v2-cod-control-secrets/admin-gateway-client.key" \
    "V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64:$admin_pin" \
    "V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64:$admin_pin_next" \
    "V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE:/run/rageauth-v2-cod-control-secrets/gateway-admin-approval-private.pem" \
    "V2_SCOPED_ADMIN_ACCOUNTS_FILE:/run/rageauth-v2-cod-control-secrets/scoped-admin-accounts.json" \
    "LICENSE_GATE_ALLOWED_APPLICATION_IDS:$APPLICATION_ID" \
    "LOG_MONITOR_SERVICE_NAME:rageauth-v2-cod-control"
do
    set_env "$COD_ROOT/config/backend.env" "${assignment%%:*}" "${assignment#*:}"
done

copy_replace root root 0400 "$PRIMARY_ROOT/config/gateway.env" "$COD_ROOT/config/gateway.env"
for assignment in \
    "RAGEAUTH_APPLICATION_ID:$APPLICATION_ID" \
    "RAGEAUTH_TLS_SPKI_SHA256_B64:$adapter_pin_a" \
    "RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64:$adapter_pin_b" \
    "TRUSTED_PROXY_CIDRS:10.67.0.2/32,10.67.0.4/32" \
    "LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL:$approval_public" \
    "REMOTE_AUDIT_URL:https://audit-v2-cod:3210/internal/audit/v1" \
    "REMOTE_AUDIT_SPKI_SHA256_B64:$audit_pin" \
    "REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64:$audit_pin_next" \
    "V2_APPLICATION_ID:$APPLICATION_ID" \
    "V2_SIGNING_KEY_ID:$SIGNING_KEY_ID" \
    "V2_SIGNING_PUBLIC_KEY_B64URL:$signing_public" \
    "V2_SIGNING_SERVICE_URL:https://signer-v2-cod:3200/internal/signing/v1" \
    "V2_SIGNING_SERVICE_SPKI_SHA256_B64:$signer_pin" \
    "V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64:$signer_pin_next" \
    "V2_ARTIFACT_SHA256:$artifact_hash"
do
    set_env "$COD_ROOT/config/gateway.env" "${assignment%%:*}" "${assignment#*:}"
done

copy_replace root root 0400 "$PRIMARY_ROOT/config/core-adapter.env" \
    "$COD_ROOT/config/core-adapter.env"
set_env "$COD_ROOT/config/core-adapter.env" CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256 \
    "$gateway_client_fingerprint"
set_env "$COD_ROOT/config/core-adapter.env" CORE_ADAPTER_REDIS_PREFIX \
    rageauth:v2:cod:core-adapter

copy_replace root root 0400 "$PRIMARY_ROOT/config/signer.env" "$COD_ROOT/config/signer.env"
for assignment in \
    "TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256:$gateway_client_fingerprint" \
    "TRUST_SERVICE_REDIS_PREFIX:rageauth:v2:cod:trust:signer" \
    "TRUST_SIGNING_KEY_ID:$SIGNING_KEY_ID" \
    "TRUST_SIGNING_APPLICATION_ID:$APPLICATION_ID"
do
    set_env "$COD_ROOT/config/signer.env" "${assignment%%:*}" "${assignment#*:}"
done

copy_replace root root 0400 "$PRIMARY_ROOT/config/audit.env" "$COD_ROOT/config/audit.env"
for assignment in \
    "TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256:$gateway_client_fingerprint" \
    "TRUST_SERVICE_REDIS_PREFIX:rageauth:v2:cod:trust:audit" \
    "TRUST_AUDIT_LOG_PATH:/var/lib/rageauth-v2-audit/security-chain.jsonl"
do
    set_env "$COD_ROOT/config/audit.env" "${assignment%%:*}" "${assignment#*:}"
done

gateway_image="$(env_value V2_RC6_GATEWAY_IMAGE "$PRIMARY_ROOT/.env.compose")"
backend_image="$(env_value V2_RC6_BACKEND_IMAGE "$PRIMARY_ROOT/.env.compose")"
redis_image="$(env_value V2_RC6_REDIS_IMAGE "$PRIMARY_ROOT/.env.compose")"
nginx_image="$(env_value V2_RC6_NGINX_IMAGE "$PRIMARY_ROOT/.env.compose")"
compose_env="V2_COD_GATEWAY_IMAGE=$gateway_image
V2_COD_BACKEND_IMAGE=$backend_image
V2_COD_REDIS_IMAGE=$redis_image
V2_COD_NGINX_IMAGE=$nginx_image
V2_COD_APPLICATION_ID=$APPLICATION_ID
V2_COD_PRIMARY_BACKEND_ENV_FILE=$PRIMARY_ROOT/config/backend.env
V2_COD_BACKEND_ENV_FILE=$COD_ROOT/config/backend.env
V2_COD_GATEWAY_ENV_FILE=$COD_ROOT/config/gateway.env
V2_COD_CORE_ADAPTER_ENV_FILE=$COD_ROOT/config/core-adapter.env
V2_COD_SIGNER_ENV_FILE=$COD_ROOT/config/signer.env
V2_COD_AUDIT_ENV_FILE=$COD_ROOT/config/audit.env
V2_COD_CONTROL_SECRET_ROOT=$PRIMARY_ROOT/secrets/control
V2_COD_APPLICATION_CONTROL_SECRET_ROOT=$COD_ROOT/secrets/control
V2_COD_GATEWAY_SECRET_ROOT=$COD_ROOT/secrets/gateway
V2_COD_CORE_ADAPTER_A_SECRET_ROOT=$COD_ROOT/secrets/core-adapter-a
V2_COD_CORE_ADAPTER_B_SECRET_ROOT=$COD_ROOT/secrets/core-adapter-b
V2_COD_SIGNER_SECRET_ROOT=$COD_ROOT/secrets/signer
V2_COD_AUDIT_SECRET_ROOT=$COD_ROOT/secrets/audit
V2_COD_ADMIN_BRIDGE_SECRET_ROOT=$COD_ROOT/secrets/admin-bridge
V2_COD_RUNTIME_REDIS_CONFIG_ROOT=$COD_ROOT/redis/runtime/config
V2_COD_RUNTIME_REDIS_DATA_ROOT=$COD_ROOT/redis/runtime/data
V2_COD_CONTROL_STORAGE_ROOT=$PRIMARY_ROOT/storage
V2_COD_PRIMARY_CORE_EXPORT_ROOT=$PRIMARY_ROOT/storage/core-export
V2_COD_CORE_EXPORT_ROOT=$COD_ROOT/storage/core-export
V2_COD_CONTROL_LOG_ROOT=$COD_ROOT/logs/control
V2_COD_GATEWAY_A_LOG_ROOT=$COD_ROOT/logs/gateway-a
V2_COD_GATEWAY_B_LOG_ROOT=$COD_ROOT/logs/gateway-b
V2_COD_AUDIT_DATA_ROOT=$COD_ROOT/audit-data
V2_COD_ARTIFACT_ROOT=$COD_ROOT/artifacts
V2_COD_ADMIN_BRIDGE_CONFIG=$COD_ROOT/isolated-admin-bridge-cod-nginx.conf
V2_COD_PUBLIC_NETWORK=rageauth-v2-cod-public
V2_COD_GATEWAY_CORE_NETWORK=rageauth-v2-cod-gateway-core
V2_COD_TRUST_NETWORK=rageauth-v2-cod-trust
V2_COD_ADMIN_NETWORK=rageauth-v2-cod-admin
V2_COD_RUNTIME_DATA_NETWORK=rageauth-v2-cod-runtime-data
V2_COD_CONTROL_NETWORK=rageauth-v2-isolated-control
V2_COD_DATA_NETWORK=rageauth-v2-isolated-data
V2_COD_UPSTREAM_NETWORK=rageauth-v2-isolated-upstream
V2_COD_EGRESS_NETWORK=rageauth-v2-isolated-egress
"
write_text root root 0400 "$COD_ROOT/.env.compose" "$compose_env"

printf '%s' "$PUBLIC_GATEWAY_URL" |
    grep -Eq '^https://api\.ragebyte\.xyz/v2-cod-loader-gateway$' ||
    fail "Call of Duty public gateway URL is invalid"
printf '%s' "$PUBLIC_TLS_SPKI_PIN" |
    grep -Eq '^sha256//[A-Za-z0-9+/]{43}=;sha256//[A-Za-z0-9+/]{43}=$' ||
    fail "Call of Duty public TLS pinset is invalid"
primary_pin="${PUBLIC_TLS_SPKI_PIN%%;*}"
secondary_pin="${PUBLIC_TLS_SPKI_PIN#*;}"
[ "$primary_pin" != "$secondary_pin" ] ||
    fail "Call of Duty public TLS pins must be distinct"
loader_version="$(env_value ALLOWED_LOADER_VERSIONS "$COD_ROOT/config/gateway.env")"
public_config="RAGEAUTH_V2_BASE_URL=$PUBLIC_GATEWAY_URL
RAGEAUTH_V2_GATEWAY_URL=$PUBLIC_GATEWAY_URL
RAGEAUTH_V2_APPLICATION_ID=$APPLICATION_ID
RAGEAUTH_V2_LOADER_VERSION=$loader_version
RAGEAUTH_V2_SIGNING_KEY_ID=$SIGNING_KEY_ID
RAGEAUTH_V2_SERVER_PUBLIC_KEY=$signing_public
RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID=$STANDBY_SIGNING_KEY_ID
RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY=$standby_signing_public
RAGEAUTH_V2_TLS_SPKI_PIN=$PUBLIC_TLS_SPKI_PIN
RAGEAUTH_V2_TLS_CA_CERT_FILE=v2-public-edge-ca.pem
RAGEAUTH_V2_ARTIFACT_SHA256=$artifact_hash
"
write_text root root 0444 "$COD_ROOT/public-sdk-config.env" "$public_config"
ca_bundle="$COD_ROOT/v2-public-edge-ca.pem.tmp.$$"
[ ! -L "$COD_ROOT/v2-public-edge-ca.pem" ] ||
    fail "Refusing to replace a symbolic link: $COD_ROOT/v2-public-edge-ca.pem"
cat "$SCRIPT_ROOT/isrg-root-x1.pem" "$PRIMARY_ROOT/v2-public-edge-ca.pem" >"$ca_bundle"
chown root:root "$ca_bundle"
chmod 0444 "$ca_bundle"
mv -f "$ca_bundle" "$COD_ROOT/v2-public-edge-ca.pem"
write_text root root 0444 "$COD_ROOT/.provisioned" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')\n"

docker compose --env-file "$COD_ROOT/.env.compose" \
    -f "$COD_ROOT/docker-compose.v2-cod.yml" config --quiet
printf 'Call of Duty V2 application identity and isolated gateway are provisioned.\n'
printf 'Application ID: %s\n' "$APPLICATION_ID"
