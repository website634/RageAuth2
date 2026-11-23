#!/bin/sh
set -eu

IMAGE="${1:-}"
COSIGN_PUBLIC_KEY="${2:-}"
REPORT_ROOT="${REPORT_ROOT:-/var/log/rageauth-v2-production}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 ||
        fail "Required command is missing: $1"
}

[ -n "$IMAGE" ] || fail "Pass the immutable production image reference"
[ -n "$COSIGN_PUBLIC_KEY" ] || fail "Pass the Cosign public key path"
printf '%s' "$IMAGE" |
    grep -Eq '^[A-Za-z0-9._:/-]+@sha256:[0-9a-f]{64}$' ||
    fail "The image must be referenced by an exact sha256 digest"
[ -f "$COSIGN_PUBLIC_KEY" ] ||
    fail "Cosign public key not found: $COSIGN_PUBLIC_KEY"

require_command cosign
require_command docker
require_command install
require_command trivy

umask 077
install -d -m 0700 "$REPORT_ROOT"
timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
report="$REPORT_ROOT/image-verification-$timestamp.log"

{
    printf 'image=%s\n' "$IMAGE"
    printf 'verified_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    docker pull "$IMAGE"
    cosign verify --key "$COSIGN_PUBLIC_KEY" "$IMAGE"
    cosign verify-attestation \
        --key "$COSIGN_PUBLIC_KEY" \
        --type slsaprovenance \
        "$IMAGE"
    cosign verify-attestation \
        --key "$COSIGN_PUBLIC_KEY" \
        --type spdxjson \
        "$IMAGE"
    trivy image \
        --quiet \
        --scanners vuln,secret \
        --severity HIGH,CRITICAL \
        --exit-code 1 \
        "$IMAGE"
} 2>&1 | tee "$report"

chmod 0600 "$report"
printf 'Verified signed image, provenance, SBOM, and vulnerability gate.\n'
printf 'Report: %s\n' "$report"
