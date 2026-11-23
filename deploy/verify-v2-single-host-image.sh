#!/bin/sh
set -eu

ROOT="${SINGLE_HOST_ROOT:-/opt/rageauth-v2-single-host}"
COMPOSE_ENV="$ROOT/.env.compose"
TRUSTED_RELEASE_PUBLIC_RAW="$ROOT/release/current/release-signing-public.raw"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

read_env_value() {
    key="$1"
    awk -v key="$key" '
        index($0, key "=") == 1 {
            value = substr($0, length(key) + 2)
        }
        END { gsub(/\r$/, "", value); print value }
    ' "$COMPOSE_ENV"
}

read_manifest_value() {
    key="$1"
    awk -v key="$key" '
        index($0, key "=") == 1 {
            value = substr($0, length(key) + 2)
        }
        END { gsub(/\r$/, "", value); print value }
    ' "$manifest"
}

verify_manifest_hash() {
    key="$1"
    file="$2"
    expected="$(read_manifest_value "$key")"
    printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$' ||
        fail "Signed manifest hash is malformed: $key"
    [ "$expected" = "$(sha256sum "$file" | awk '{print $1}')" ] ||
        fail "Signed evidence hash differs: $file"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk cat cmp docker find grep id mktemp openssl readlink rm sha256sum stat tail; do
    command -v "$command" >/dev/null 2>&1 || fail "Missing command: $command"
done
[ -f "$COMPOSE_ENV" ] || fail "Missing $COMPOSE_ENV"
[ -f "$TRUSTED_RELEASE_PUBLIC_RAW" ] && [ ! -L "$TRUSTED_RELEASE_PUBLIC_RAW" ] ||
    fail "Provisioned release trust anchor is missing"
[ "$(stat -c %U:%G "$TRUSTED_RELEASE_PUBLIC_RAW")" = root:root ] &&
[ "$(stat -c %a "$TRUSTED_RELEASE_PUBLIC_RAW")" = 444 ] ||
    fail "Provisioned release trust anchor has unsafe ownership or mode"
image="$(read_env_value V2_GATEWAY_IMAGE)"
printf '%s' "$image" |
    grep -Eq '^sha256:[0-9a-f]{64}$' ||
    fail "V2_GATEWAY_IMAGE must use an immutable local content ID"
redis_image="$(read_env_value V2_REDIS_IMAGE)"
edge_image="$(read_env_value V2_EDGE_IMAGE)"
for pair in \
    "redis_image:$redis_image" \
    "edge_image:$edge_image"
do
    name="${pair%%:*}"
    value="${pair#*:}"
    printf '%s' "$value" |
        grep -Eq '^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$' ||
        fail "$name is not immutable"
done
current_link="$ROOT/release/current-link"
[ -L "$current_link" ] || fail "Current release link is missing"
release_id="$(readlink "$current_link")"
printf '%s' "$release_id" | grep -Eq '^[0-9A-Za-z._-]{8,64}$' ||
    fail "Current release link is malformed"
release_root="$ROOT/release/$release_id"
[ -d "$release_root" ] && [ ! -L "$release_root" ] ||
    fail "Current release directory is invalid"
[ "$(stat -c %U:%G "$release_root")" = "root:root" ] ||
    fail "Release evidence must be owned by root"
[ "$(stat -c %a "$release_root")" = 500 ] ||
    fail "Release evidence directory must be immutable to its owner"
! find "$release_root" -xdev -type l | grep -q . ||
    fail "Release evidence must not contain symbolic links"
! find "$release_root" -xdev \( ! -user root -o -perm /0222 \) -print | grep -q . ||
    fail "Release evidence has unsafe ownership or writable content"
manifest="$release_root/release-manifest.txt"
signature="$release_root/release-manifest.sig"
public_key="$release_root/release-signing-public.pem"
[ -f "$manifest" ] && [ -f "$signature" ] && [ -f "$public_key" ] ||
    fail "Signed release evidence is incomplete"
temporary_public="$(mktemp)"
trap 'rm -f "$temporary_public"' EXIT HUP INT TERM
openssl pkey -pubin -in "$public_key" -outform DER 2>/dev/null |
    tail -c 32 >"$temporary_public"
cmp -s "$temporary_public" "$TRUSTED_RELEASE_PUBLIC_RAW" ||
    fail "Release signer does not match the provisioned trust anchor"
openssl pkeyutl -verify -rawin -pubin -inkey "$public_key" \
    -in "$manifest" -sigfile "$signature" >/dev/null ||
    fail "Release manifest signature is invalid"
(cd "$release_root" && sha256sum --check --strict SHA256SUMS >/dev/null) ||
    fail "Release evidence hash verification failed"
[ "$(read_manifest_value format)" = "rageauth-v2-single-host-release-v3" ] ||
    fail "Release manifest format is unsupported"
[ "$(read_manifest_value profile)" = "single-host-hardened" ] ||
    fail "Release manifest uses the wrong security profile"
[ "$(read_manifest_value release_id)" = "$release_id" ] ||
    fail "Release ID does not match the current link"
[ "$(read_manifest_value image)" = "$image" ] ||
    fail "Compose image differs from the signed release manifest"
[ "$(read_manifest_value redis_image)" = "$redis_image" ] ||
    fail "Redis image differs from the signed release manifest"
[ "$(read_manifest_value edge_image)" = "$edge_image" ] ||
    fail "Edge image differs from the signed release manifest"
[ "$(read_manifest_value artifact_sha256)" = \
  "$(sha256sum "$ROOT/artifacts/loader.bin" | awk '{print $1}')" ] ||
    fail "The protected artifact differs from the signed release"
verify_manifest_hash sbom_sha256 "$release_root/sbom.spdx.json"
verify_manifest_hash trivy_report_sha256 "$release_root/trivy-full.json"
verify_manifest_hash redis_sbom_sha256 "$release_root/sbom-redis.spdx.json"
verify_manifest_hash edge_sbom_sha256 "$release_root/sbom-edge.spdx.json"
verify_manifest_hash redis_trivy_report_sha256 "$release_root/trivy-redis-full.json"
verify_manifest_hash edge_trivy_report_sha256 "$release_root/trivy-edge-full.json"
verify_manifest_hash image_archive_sha256 "$release_root/gateway-image.tar.gz"
verify_manifest_hash deployment_files_sha256 "$release_root/deployment-SHA256SUMS"
(cd "$ROOT" && sha256sum --check --strict "$release_root/deployment-SHA256SUMS" >/dev/null) ||
    fail "Operational deployment files differ from the signed release"
source_tree_hash="$(cat "$release_root/source-tree.sha256")"
printf '%s' "$source_tree_hash" | grep -Eq '^[0-9a-f]{64}$' ||
    fail "Source-tree hash evidence is malformed"
[ "$(read_manifest_value source_tree_sha256)" = "$source_tree_hash" ] ||
    fail "Signed source-tree hash differs from release evidence"
if ! docker image inspect "$image" >/dev/null 2>&1; then
    [ "${V2_RESTORE_MISSING_IMAGE:-false}" = true ] ||
        fail "The signed image is not present locally"
    docker load --input "$release_root/gateway-image.tar.gz" >/dev/null
    docker image inspect "$image" >/dev/null 2>&1 ||
        fail "The signed archive did not restore the expected image ID"
fi
[ "$(docker image inspect --format '{{.Id}}' "$image")" = "$(read_manifest_value image_id)" ] ||
    fail "Local image ID differs from the signed manifest"
[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = \
  "$(read_manifest_value git_commit)" ] ||
    fail "Local image revision differs from the signed source commit"
[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image")" = \
  "$release_id" ] ||
    fail "Local image version differs from the signed release ID"
[ "$(docker image inspect --format '{{.Config.User}}' "$image")" = "10001:10001" ] ||
    fail "The signed image does not use UID 10001"
for dependency_image in "$redis_image" "$edge_image"; do
    docker image inspect "$dependency_image" >/dev/null 2>&1 ||
        fail "A signed dependency image is not present locally: $dependency_image"
done
rm -f "$temporary_public"
trap - EXIT HUP INT TERM
printf 'Single-host image provenance verified: %s\n' "$image"
