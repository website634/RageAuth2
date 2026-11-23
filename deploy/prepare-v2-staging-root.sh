#!/bin/sh
set -eu

ARCHIVE="${1:-/tmp/RageAuth-v2-RC5.1-vps-staging-bundle.zip}"
TARGET="${STAGING_ROOT:-/opt/rageauth-v2-staging}"
EXPECTED_SHA256="${EXPECTED_BUNDLE_SHA256:-}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
[ -n "$EXPECTED_SHA256" ] || fail "EXPECTED_BUNDLE_SHA256 is required"
[ -f "$ARCHIVE" ] || fail "Bundle archive not found: $ARCHIVE"
[ "${TARGET#/}" != "$TARGET" ] || fail "Target must be an absolute path"
case "$TARGET" in
    /|/opt|/tmp) fail "Refusing unsafe target path: $TARGET" ;;
esac
[ ! -e "$TARGET" ] || fail "Target already exists: $TARGET"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"

actual_sha256="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
[ "$actual_sha256" = "$EXPECTED_SHA256" ] ||
    fail "Bundle SHA-256 mismatch"

incoming="${TARGET}.incoming.$$"
case "$incoming" in
    "$TARGET".incoming.*) ;;
    *) fail "Unsafe incoming path: $incoming" ;;
esac
[ ! -e "$incoming" ] || fail "Incoming path already exists: $incoming"
install -d -m 0700 "$incoming"

cleanup() {
    status="$?"
    trap - EXIT HUP INT TERM
    if [ "$status" -ne 0 ] && [ -d "$incoming" ]; then
        rm -rf -- "$incoming"
    fi
    exit "$status"
}
trap cleanup EXIT HUP INT TERM

python3 - "$ARCHIVE" "$incoming" <<'PY'
from pathlib import Path, PurePosixPath
import shutil
from zipfile import ZipFile
import sys

archive = Path(sys.argv[1])
destination = Path(sys.argv[2])

with ZipFile(archive) as bundle:
    for member in bundle.infolist():
        normalized = member.filename.replace("\\", "/")
        path = PurePosixPath(normalized)
        if (
            not path.parts
            or path.is_absolute()
            or ".." in path.parts
            or any(part in ("", ".") for part in path.parts)
        ):
            raise SystemExit(f"Unsafe archive path: {member.filename}")
        target = destination.joinpath(*path.parts)
        if member.is_dir() or normalized.endswith("/"):
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with bundle.open(member) as source, target.open("wb") as output:
            shutil.copyfileobj(source, output)
PY

cd "$incoming"
sha256sum -c BUNDLE-SHA256SUMS.txt

unexpected="$(
    find . -mindepth 1 -maxdepth 1 \
        ! -name source \
        ! -name BUNDLE-SHA256SUMS.txt \
        ! -name docker-compose.v2-staging.yml \
        ! -name install-v2-staging-route.sh \
        ! -name nginx-v2-staging-location.conf \
        ! -name nginx-v2-staging-upstream.conf \
        ! -name prepare-v2-staging-root.sh \
        ! -name provision-v2-staging.sh \
        ! -name README.md \
        ! -name rollback-v2-staging.sh \
        ! -name validate-v2-staging.sh \
        -print
)"
[ -z "$unexpected" ] || fail "Bundle contains an unexpected root entry"

[ -f source/gateway/Dockerfile ] || fail "Gateway Dockerfile is missing"
[ -f source/gateway/pnpm-lock.yaml ] || fail "Gateway lockfile is missing"
[ -z "$(find . -type l -print -quit)" ] || fail "Bundle must not contain symbolic links"

chmod 0700 "$incoming"
chmod 0700 \
    provision-v2-staging.sh \
    install-v2-staging-route.sh \
    validate-v2-staging.sh \
    rollback-v2-staging.sh
chmod 0600 docker-compose.v2-staging.yml
chmod 0644 \
    BUNDLE-SHA256SUMS.txt \
    README.md \
    nginx-v2-staging-location.conf \
    nginx-v2-staging-upstream.conf
find source -type d -exec chmod 0750 {} +
find source -type f -exec chmod 0640 {} +

cd /
mv "$incoming" "$TARGET"
trap - EXIT HUP INT TERM
printf 'STAGING_ROOT_READY=%s\n' "$TARGET"
printf 'BUNDLE_SHA256=%s\n' "$actual_sha256"
