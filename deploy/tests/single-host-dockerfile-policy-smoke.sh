#!/bin/sh
set -eu

DEPLOY_ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
POLICY="$DEPLOY_ROOT/validate-v2-dockerfile-base-pins.sh"
TEST_ROOT="$(mktemp -d)"

cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

digest="$(printf 'a%.0s' $(seq 1 64))"
cat >"$TEST_ROOT/valid.Dockerfile" <<EOF
FROM node:22-alpine@sha256:$digest AS deps
FROM deps AS build
FROM node:22-alpine@sha256:$digest AS runtime
EOF
sh "$POLICY" "$TEST_ROOT/valid.Dockerfile" ||
    fail "Pinned external images and a prior stage alias were rejected"

cat >"$TEST_ROOT/unpinned.Dockerfile" <<'EOF'
FROM node:latest AS runtime
EOF
if sh "$POLICY" "$TEST_ROOT/unpinned.Dockerfile"; then
    fail "An unpinned external image was accepted"
fi

cat >"$TEST_ROOT/forward-alias.Dockerfile" <<EOF
FROM later AS build
FROM node:22-alpine@sha256:$digest AS later
EOF
if sh "$POLICY" "$TEST_ROOT/forward-alias.Dockerfile"; then
    fail "A forward stage alias bypassed the pin policy"
fi

printf 'PASS: Dockerfile digest policy and prior-stage alias handling\n'
