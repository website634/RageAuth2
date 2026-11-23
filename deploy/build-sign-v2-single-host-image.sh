#!/bin/sh
set -eu
umask 077

ROOT="${SINGLE_HOST_ROOT:-/opt/rageauth-v2-single-host}"
SOURCE_ROOT="${V2_SOURCE_ROOT:-/srv/rageauth-v2/source}"
COMPOSE_ENV="$ROOT/.env.compose"
IMAGE_REPOSITORY="${V2_LOCAL_IMAGE_REPOSITORY:-rageauth/v2-gateway}"
RELEASE_ID="${V2_RELEASE_ID:-$(date -u '+%Y%m%dT%H%M%SZ')}"
RELEASE_ROOT="$ROOT/release/$RELEASE_ID"
RELEASE_KEY="$ROOT/offline/release-signing-private.pem"
RELEASE_PASSPHRASE="$ROOT/offline/release-signing-passphrase"
DOCKERFILE_POLICY="$ROOT/validate-v2-dockerfile-base-pins.sh"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 ||
        fail "Required command is missing: $1"
}

for command in awk cat chmod date docker git grep gzip head id install ln mv openssl rm sha256sum stat syft tail trivy; do
    require_command "$command"
done
[ "$(trivy --version | awk '/^Version:/ {print $2; exit}')" = 0.70.0 ] ||
    fail "Trivy must be the reviewed 0.70.0 build"
[ "$(syft version | awk '/^Version:/ {print $2; exit}')" = 1.44.0 ] ||
    fail "Syft must be the reviewed 1.44.0 build"
[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
printf '%s' "$IMAGE_REPOSITORY" | grep -Eq '^[A-Za-z0-9._/-]{3,128}$' ||
    fail "V2_LOCAL_IMAGE_REPOSITORY has an invalid format"
printf '%s' "$RELEASE_ID" | grep -Eq '^[0-9A-Za-z._-]{8,64}$' ||
    fail "V2_RELEASE_ID has an invalid format"
[ -f "$COMPOSE_ENV" ] || fail "Missing $COMPOSE_ENV"
[ -f "$RELEASE_KEY" ] && [ -f "$RELEASE_PASSPHRASE" ] ||
    fail "Release signing material is missing"
[ -f "$SOURCE_ROOT/gateway/Dockerfile" ] ||
    fail "Gateway source is missing from $SOURCE_ROOT"
[ -d "$SOURCE_ROOT/.git" ] || fail "V2 source must be an isolated Git checkout"
[ -x "$DOCKERFILE_POLICY" ] || fail "Dockerfile base-image policy is unavailable"

read_env_value() {
    file="$1"
    key="$2"
    awk -v key="$key" '
        index($0, key "=") == 1 {
            value = substr($0, length(key) + 2)
        }
        END { gsub(/\r$/, "", value); print value }
    ' "$file"
}

validate_immutable_image() {
    name="$1"
    image="$2"
    printf '%s' "$image" |
        grep -Eq '^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$' ||
        fail "$name must use an immutable sha256 image digest"
    docker image inspect "$image" >/dev/null 2>&1 ||
        fail "$name is not present locally: $image"
}

git -C "$SOURCE_ROOT" diff --quiet --exit-code ||
    fail "V2 source has unstaged changes"
git -C "$SOURCE_ROOT" diff --cached --quiet --exit-code ||
    fail "V2 source has staged but uncommitted changes"
[ -z "$(git -C "$SOURCE_ROOT" status --porcelain --untracked-files=normal)" ] ||
    fail "V2 source contains untracked files"
commit="$(git -C "$SOURCE_ROOT" rev-parse --verify HEAD)"
remote="$(git -C "$SOURCE_ROOT" remote get-url origin 2>/dev/null || true)"
case "$remote" in
    file://*|/*) ;;
    *) fail "The account-free profile requires an isolated local Git origin" ;;
esac
git -C "$SOURCE_ROOT" merge-base --is-ancestor "$commit" origin/main 2>/dev/null ||
    fail "The release commit is not present on the local origin/main ref"

"$DOCKERFILE_POLICY" "$SOURCE_ROOT/gateway/Dockerfile" ||
    fail "Dockerfile base-image policy rejected the release"

[ ! -e "$RELEASE_ROOT" ] || fail "Release ID already exists: $RELEASE_ID"
install -d -m 0700 "$RELEASE_ROOT"

redis_image="$(read_env_value "$COMPOSE_ENV" V2_REDIS_IMAGE)"
edge_image="$(read_env_value "$COMPOSE_ENV" V2_EDGE_IMAGE)"
validate_immutable_image V2_REDIS_IMAGE "$redis_image"
validate_immutable_image V2_EDGE_IMAGE "$edge_image"

tag="$IMAGE_REPOSITORY:$RELEASE_ID"
docker build --pull=false --no-cache \
    --label "org.opencontainers.image.title=RageAuth V2 Gateway" \
    --label "org.opencontainers.image.version=$RELEASE_ID" \
    --label "org.opencontainers.image.revision=$commit" \
    --label "org.opencontainers.image.created=$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    --tag "$tag" "$SOURCE_ROOT/gateway"

docker image inspect "$tag" >"$RELEASE_ROOT/image-inspect.json"
[ "$(docker image inspect --format '{{.Config.User}}' "$tag")" = "10001:10001" ] ||
    fail "Built image does not use the unprivileged runtime UID"
[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$tag")" = "$commit" ] ||
    fail "Built image revision label differs from the release commit"
[ "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$tag")" = "$RELEASE_ID" ] ||
    fail "Built image version label differs from the release ID"

trivy image --quiet --format json --output "$RELEASE_ROOT/trivy-full.json" "$tag"
trivy image --quiet --severity CRITICAL --exit-code 1 "$tag"
trivy image --quiet --severity HIGH --ignore-unfixed --exit-code 1 "$tag"
syft "$tag" -o spdx-json="$RELEASE_ROOT/sbom.spdx.json"
for dependency in redis edge; do
    case "$dependency" in
        redis) dependency_image="$redis_image" ;;
        edge) dependency_image="$edge_image" ;;
        *) fail "Unsupported dependency image: $dependency" ;;
    esac
    trivy image --quiet --format json \
        --output "$RELEASE_ROOT/trivy-$dependency-full.json" \
        "$dependency_image"
    trivy image --quiet --severity CRITICAL --exit-code 1 "$dependency_image"
    trivy image --quiet --severity HIGH --ignore-unfixed --exit-code 1 \
        "$dependency_image"
    syft "$dependency_image" \
        -o "spdx-json=$RELEASE_ROOT/sbom-$dependency.spdx.json"
done

image_id="$(docker image inspect --format '{{.Id}}' "$tag")"
printf '%s' "$image_id" | grep -Eq '^sha256:[0-9a-f]{64}$' ||
    fail "Docker did not return an immutable local image ID"
docker save --output "$RELEASE_ROOT/gateway-image.tar" "$tag"
gzip -9 -n "$RELEASE_ROOT/gateway-image.tar"
archive_hash="$(sha256sum "$RELEASE_ROOT/gateway-image.tar.gz" | awk '{print $1}')"
(
    cd "$ROOT"
    sha256sum \
        build-sign-v2-single-host-image.sh \
        deploy-v2-single-host.sh \
        docker-compose.v2-single-host.yml \
        edge/nginx.conf \
        nginx-v2-single-host-location.conf \
        nginx-v2-single-host-upstream.conf \
        preflight-v2-single-host.sh \
        rollback-v2-single-host.sh \
        validate-v2-dockerfile-base-pins.sh \
        v1-bridge/nginx.conf \
        verify-v2-single-host-image.sh
) >"$RELEASE_ROOT/deployment-SHA256SUMS"
deployment_hash="$(sha256sum "$RELEASE_ROOT/deployment-SHA256SUMS" | awk '{print $1}')"

git -C "$SOURCE_ROOT" archive --format=tar HEAD |
    sha256sum | awk '{print $1}' >"$RELEASE_ROOT/source-tree.sha256"
source_hash="$(cat "$RELEASE_ROOT/source-tree.sha256")"
dockerfile_hash="$(sha256sum "$SOURCE_ROOT/gateway/Dockerfile" | awk '{print $1}')"
lock_hash="$(sha256sum "$SOURCE_ROOT/gateway/pnpm-lock.yaml" | awk '{print $1}')"
artifact_hash="$(sha256sum "$ROOT/artifacts/loader.bin" | awk '{print $1}')"
sbom_hash="$(sha256sum "$RELEASE_ROOT/sbom.spdx.json" | awk '{print $1}')"
scan_hash="$(sha256sum "$RELEASE_ROOT/trivy-full.json" | awk '{print $1}')"
redis_sbom_hash="$(sha256sum "$RELEASE_ROOT/sbom-redis.spdx.json" | awk '{print $1}')"
edge_sbom_hash="$(sha256sum "$RELEASE_ROOT/sbom-edge.spdx.json" | awk '{print $1}')"
redis_scan_hash="$(sha256sum "$RELEASE_ROOT/trivy-redis-full.json" | awk '{print $1}')"
edge_scan_hash="$(sha256sum "$RELEASE_ROOT/trivy-edge-full.json" | awk '{print $1}')"

manifest="$RELEASE_ROOT/release-manifest.txt"
{
    printf 'format=rageauth-v2-single-host-release-v3\n'
    printf 'profile=single-host-hardened\n'
    printf 'release_id=%s\n' "$RELEASE_ID"
    printf 'git_commit=%s\n' "$commit"
    printf 'source_tree_sha256=%s\n' "$source_hash"
    printf 'dockerfile_sha256=%s\n' "$dockerfile_hash"
    printf 'lockfile_sha256=%s\n' "$lock_hash"
    printf 'image=%s\n' "$image_id"
    printf 'image_id=%s\n' "$image_id"
    printf 'image_archive_sha256=%s\n' "$archive_hash"
    printf 'deployment_files_sha256=%s\n' "$deployment_hash"
    printf 'redis_image=%s\n' "$redis_image"
    printf 'edge_image=%s\n' "$edge_image"
    printf 'artifact_sha256=%s\n' "$artifact_hash"
    printf 'sbom_sha256=%s\n' "$sbom_hash"
    printf 'trivy_report_sha256=%s\n' "$scan_hash"
    printf 'redis_sbom_sha256=%s\n' "$redis_sbom_hash"
    printf 'edge_sbom_sha256=%s\n' "$edge_sbom_hash"
    printf 'redis_trivy_report_sha256=%s\n' "$redis_scan_hash"
    printf 'edge_trivy_report_sha256=%s\n' "$edge_scan_hash"
    printf 'built_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
} >"$manifest"

openssl pkey -in "$RELEASE_KEY" -passin "file:$RELEASE_PASSPHRASE" \
    -pubout -out "$RELEASE_ROOT/release-signing-public.pem"
openssl pkeyutl -sign -rawin \
    -inkey "$RELEASE_KEY" -passin "file:$RELEASE_PASSPHRASE" \
    -in "$manifest" -out "$RELEASE_ROOT/release-manifest.sig"
openssl pkeyutl -verify -rawin -pubin \
    -inkey "$RELEASE_ROOT/release-signing-public.pem" \
    -in "$manifest" -sigfile "$RELEASE_ROOT/release-manifest.sig" >/dev/null ||
    fail "Release signature self-verification failed"

sha256sum \
    "$RELEASE_ROOT/deployment-SHA256SUMS" \
    "$RELEASE_ROOT/gateway-image.tar.gz" \
    "$RELEASE_ROOT/image-inspect.json" \
    "$RELEASE_ROOT/release-manifest.sig" \
    "$RELEASE_ROOT/release-manifest.txt" \
    "$RELEASE_ROOT/release-signing-public.pem" \
    "$RELEASE_ROOT/sbom-edge.spdx.json" \
    "$RELEASE_ROOT/sbom-redis.spdx.json" \
    "$RELEASE_ROOT/sbom.spdx.json" \
    "$RELEASE_ROOT/source-tree.sha256" \
    "$RELEASE_ROOT/trivy-edge-full.json" \
    "$RELEASE_ROOT/trivy-full.json" \
    "$RELEASE_ROOT/trivy-redis-full.json" \
    >"$RELEASE_ROOT/SHA256SUMS"

temporary_env="$COMPOSE_ENV.tmp.$$"
awk -v image="$image_id" '
    /^V2_GATEWAY_IMAGE=/ {
        print "V2_GATEWAY_IMAGE=" image
        replaced = 1
        next
    }
    { print }
    END { if (!replaced) exit 42 }
' "$COMPOSE_ENV" >"$temporary_env" ||
    fail "Could not update V2_GATEWAY_IMAGE"
chmod 0600 "$temporary_env"
mv -f "$temporary_env" "$COMPOSE_ENV"

rm -f "$ROOT/release/current.next"
ln -s "$RELEASE_ID" "$ROOT/release/current.next"
mv -Tf "$ROOT/release/current.next" "$ROOT/release/current-link"
chmod -R a-w "$RELEASE_ROOT"
printf 'Signed immutable V2 image prepared: %s\n' "$image_id"
printf 'No application service or public route was changed.\n'
