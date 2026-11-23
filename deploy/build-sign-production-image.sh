#!/bin/sh
set -eu

IMAGE_REPOSITORY="${IMAGE_REPOSITORY:-${1:-}}"
IMAGE_TAG="${IMAGE_TAG:-${2:-}}"
SIGNING_KEY_REFERENCE="${SIGNING_KEY_REFERENCE:-${3:-}}"
VERIFICATION_KEY="${VERIFICATION_KEY:-${4:-}}"
OUTPUT_ROOT="${OUTPUT_ROOT:-}"
SCRIPT_ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
SOURCE_ROOT="$(CDPATH= cd -- "$SCRIPT_ROOT/.." && pwd)"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 ||
        fail "Required command is missing: $1"
}

require_command cosign
require_command docker
require_command git
require_command node
require_command syft
require_command trivy

[ -n "$IMAGE_REPOSITORY" ] ||
    fail "Set IMAGE_REPOSITORY or pass it as argument 1"
[ -n "$IMAGE_TAG" ] || fail "Set IMAGE_TAG or pass it as argument 2"
[ -n "$SIGNING_KEY_REFERENCE" ] ||
    fail "Set SIGNING_KEY_REFERENCE or pass it as argument 3"
[ -n "$VERIFICATION_KEY" ] ||
    fail "Set VERIFICATION_KEY or pass it as argument 4"
printf '%s' "$IMAGE_REPOSITORY" |
    grep -Eq '^[A-Za-z0-9._:/-]+$' ||
    fail "IMAGE_REPOSITORY contains unsupported characters"
printf '%s' "$IMAGE_TAG" |
    grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' ||
    fail "IMAGE_TAG has an invalid OCI tag format"
printf '%s' "$SIGNING_KEY_REFERENCE" |
    grep -Eq '^(awskms|azurekms|gcpkms|hashivault|pkcs11|sk)[:/]' ||
    fail "The image signing key must use a KMS, HSM, or hardware token"
[ -f "$VERIFICATION_KEY" ] ||
    fail "Cosign verification key not found: $VERIFICATION_KEY"

cd "$SOURCE_ROOT"
source_revision="$(git rev-parse --verify HEAD 2>/dev/null)" ||
    fail "Production images require a committed Git revision"
printf '%s' "$source_revision" |
    grep -Eq '^[0-9a-f]{40,64}$' ||
    fail "Git returned a malformed source revision"
[ -z "$(git status --porcelain --untracked-files=normal)" ] ||
    fail "Production images require a clean worktree, including no untracked source"
source_uri="$(git config --get remote.origin.url 2>/dev/null || true)"
case "$source_uri" in
    https://*|ssh://*) ;;
    *) fail "The Git origin must be an absolute HTTPS or SSH URI" ;;
esac
case "$source_uri" in
    *://*@*) fail "The Git origin must not contain credentials" ;;
esac

if [ -z "$OUTPUT_ROOT" ]; then
    OUTPUT_ROOT="$SOURCE_ROOT/output/image-$source_revision"
fi
case "$OUTPUT_ROOT" in
    /*) ;;
    *) OUTPUT_ROOT="$SOURCE_ROOT/$OUTPUT_ROOT" ;;
esac
umask 077
mkdir -p "$OUTPUT_ROOT"

metadata="$OUTPUT_ROOT/buildx-metadata.json"
sbom="$OUTPUT_ROOT/gateway.spdx.json"
provenance="$OUTPUT_ROOT/gateway.slsa-provenance.json"
scan_report="$OUTPUT_ROOT/trivy.txt"
mutable_image="$IMAGE_REPOSITORY:$IMAGE_TAG"

build_started_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
docker buildx build \
    --platform linux/amd64 \
    --file "$SOURCE_ROOT/gateway/Dockerfile" \
    --tag "$mutable_image" \
    --provenance=mode=max \
    --sbom=true \
    --metadata-file "$metadata" \
    --push \
    "$SOURCE_ROOT/gateway"
build_finished_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

digest="$(
    node - "$metadata" <<'NODE'
const fs = require("node:fs");
const metadata = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const digest = metadata["containerimage.digest"];
if (typeof digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(digest)) {
  process.exit(1);
}
process.stdout.write(digest);
NODE
)" || fail "Buildx did not return an immutable image digest"
immutable_image="$IMAGE_REPOSITORY@$digest"

trivy image \
    --scanners vuln,secret \
    --severity HIGH,CRITICAL \
    --exit-code 1 \
    "$immutable_image" |
    tee "$scan_report"
syft "$immutable_image" -o spdx-json="$sbom"

RAGEAUTH_IMAGE="$immutable_image" \
RAGEAUTH_SOURCE_URI="$source_uri" \
RAGEAUTH_SOURCE_REVISION="$source_revision" \
RAGEAUTH_BUILD_STARTED_AT="$build_started_at" \
RAGEAUTH_BUILD_FINISHED_AT="$build_finished_at" \
node - "$provenance" <<'NODE'
const fs = require("node:fs");
const output = process.argv[2];
const image = process.env.RAGEAUTH_IMAGE;
const [repository, digest] = image.split("@");
const predicate = {
  buildDefinition: {
    buildType: "https://rageauth.app/build-types/oci-buildx/v1",
    externalParameters: {
      repository,
      platform: "linux/amd64",
      dockerfile: "gateway/Dockerfile"
    },
    internalParameters: {},
    resolvedDependencies: [
      {
        uri: process.env.RAGEAUTH_SOURCE_URI,
        digest: { gitCommit: process.env.RAGEAUTH_SOURCE_REVISION }
      }
    ]
  },
  runDetails: {
    builder: {
      id: "https://rageauth.app/builders/docker-buildx-v1"
    },
    metadata: {
      invocationId: `${process.env.RAGEAUTH_SOURCE_REVISION}:${digest}`,
      startedOn: process.env.RAGEAUTH_BUILD_STARTED_AT,
      finishedOn: process.env.RAGEAUTH_BUILD_FINISHED_AT
    }
  }
};
fs.writeFileSync(output, `${JSON.stringify(predicate, null, 2)}\n`, {
  encoding: "utf8",
  mode: 0o600
});
NODE

cosign sign --yes --key "$SIGNING_KEY_REFERENCE" "$immutable_image"
cosign attest \
    --yes \
    --key "$SIGNING_KEY_REFERENCE" \
    --type slsaprovenance \
    --predicate "$provenance" \
    "$immutable_image"
cosign attest \
    --yes \
    --key "$SIGNING_KEY_REFERENCE" \
    --type spdxjson \
    --predicate "$sbom" \
    "$immutable_image"

cosign verify --key "$VERIFICATION_KEY" "$immutable_image" >/dev/null
cosign verify-attestation \
    --key "$VERIFICATION_KEY" \
    --type slsaprovenance \
    "$immutable_image" >/dev/null
cosign verify-attestation \
    --key "$VERIFICATION_KEY" \
    --type spdxjson \
    "$immutable_image" >/dev/null

{
    printf 'V2_GATEWAY_IMAGE=%s\n' "$immutable_image"
    printf 'RAGEAUTH_SOURCE_URI=%s\n' "$source_uri"
    printf 'RAGEAUTH_SOURCE_REVISION=%s\n' "$source_revision"
} >"$OUTPUT_ROOT/image.env"
chmod 0600 "$OUTPUT_ROOT/image.env"

printf 'Production image release gate passed.\n'
printf 'Immutable image: %s\n' "$immutable_image"
printf 'Release evidence: %s\n' "$OUTPUT_ROOT"
