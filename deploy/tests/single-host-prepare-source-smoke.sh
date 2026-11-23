#!/bin/sh
set -eu

DEPLOY_ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
TEST_ROOT="$(mktemp -d)"

cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

make_candidate() {
    target="$1"
    install -d "$target/gateway/src" "$target/sdk/scripts"
    printf 'FROM scratch\n' >"$target/gateway/Dockerfile"
    printf 'lockfileVersion: test\n' >"$target/gateway/pnpm-lock.yaml"
    printf 'export const ready = true;\n' >"$target/gateway/src/index.ts"
    printf 'cmake_minimum_required(VERSION 3.25)\n' >"$target/sdk/CMakeLists.txt"
    printf '#pragma once\n' >"$target/sdk/rageauth_loader_gateway_v2.hpp"
    printf 'Write-Output production\n' >"$target/sdk/scripts/build-production.ps1"
}

run_prepare() {
    candidate="$1"
    archive="$2"
    source_parent="$3"
    origin="$4"
    V2_SOURCE_CANDIDATE_ROOT="$candidate" \
    V2_SOURCE_ARCHIVE_PATH="$archive" \
    V2_SOURCE_ARCHIVE_SHA256="$(sha256sum "$archive" | awk '{print $1}')" \
    V2_SOURCE_PARENT="$source_parent" \
    V2_LOCAL_GIT_ORIGIN="$origin" \
        sh "$DEPLOY_ROOT/prepare-v2-single-host-source.sh"
}

candidate="$TEST_ROOT/candidate"
archive="$TEST_ROOT/candidate.tar"
make_candidate "$candidate"
tar -cf "$archive" -C "$candidate" .
run_prepare "$candidate" "$archive" "$TEST_ROOT/source-parent" "$TEST_ROOT/origin.git"
[ -f "$TEST_ROOT/source-parent/source/gateway/src/index.ts" ] ||
    fail "Verified source was not installed"
[ -f "$TEST_ROOT/source-parent/source/sdk/rageauth_loader_gateway_v2.hpp" ] ||
    fail "Verified SDK source was not installed"
[ -d "$TEST_ROOT/origin.git" ] || fail "Local bare origin was not created"
[ -z "$(git -C "$TEST_ROOT/source-parent/source" status --porcelain)" ] ||
    fail "Prepared source repository is not clean"

tampered="$TEST_ROOT/tampered"
cp -a "$candidate" "$tampered"
printf 'tampered\n' >"$tampered/gateway/src/index.ts"
if run_prepare "$tampered" "$archive" "$TEST_ROOT/tampered-source" "$TEST_ROOT/tampered-origin.git"; then
    fail "Candidate/archive mismatch was accepted"
fi
[ ! -e "$TEST_ROOT/tampered-source/source" ] ||
    fail "Mismatch created a source checkout"

escape_archive="$TEST_ROOT/escape.tar"
python3 - "$escape_archive" <<'PY'
import io
import sys
import tarfile

with tarfile.open(sys.argv[1], "w") as archive:
    payload = b"escape\n"
    member = tarfile.TarInfo("../escaped")
    member.size = len(payload)
    archive.addfile(member, io.BytesIO(payload))
PY
if run_prepare "$candidate" "$escape_archive" "$TEST_ROOT/escape-source" "$TEST_ROOT/escape-origin.git"; then
    fail "Path traversal archive was accepted"
fi
[ ! -e "$TEST_ROOT/escaped" ] || fail "Archive escaped its extraction root"

printf 'PASS: hashed source extraction, candidate binding, traversal rejection\n'
