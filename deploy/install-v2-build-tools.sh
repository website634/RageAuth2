#!/bin/sh
set -eu
umask 077

TRIVY_VERSION=0.70.0
TRIVY_ARCHIVE="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
TRIVY_SHA256=8b4376d5d6befe5c24d503f10ff136d9e0c49f9127a4279fd110b727929a5aa9
TRIVY_URL="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${TRIVY_ARCHIVE}"
SYFT_VERSION=1.44.0
SYFT_ARCHIVE="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
SYFT_SHA256=0e91737aee2b5baf1d255b959630194a302335d848ff97bb07921eb6205b5f5a
SYFT_URL="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${SYFT_ARCHIVE}"
RECEIPT_ROOT="${V2_BUILD_TOOL_RECEIPT_ROOT:-/var/lib/rageauth-v2-build-tools}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

install_archive_binary() {
    name="$1"
    url="$2"
    archive="$3"
    expected="$4"
    binary="$5"
    curl --fail --silent --show-error --location \
        --proto '=https' --tlsv1.2 "$url" -o "$TEMP_ROOT/$archive"
    actual="$(sha256sum "$TEMP_ROOT/$archive" | awk '{print $1}')"
    [ "$actual" = "$expected" ] || fail "$name archive checksum mismatch"
    install -d -m 0700 "$TEMP_ROOT/$name"
    tar -xzf "$TEMP_ROOT/$archive" -C "$TEMP_ROOT/$name" "$binary"
    [ -f "$TEMP_ROOT/$name/$binary" ] && [ ! -L "$TEMP_ROOT/$name/$binary" ] ||
        fail "$name archive did not contain the expected binary"
    install -o root -g root -m 0755 "$TEMP_ROOT/$name/$binary" "/usr/local/bin/$binary"
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk curl install sha256sum tar; do
    command -v "$command" >/dev/null 2>&1 || fail "Required command is missing: $command"
done
TEMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEMP_ROOT"' EXIT HUP INT TERM

install_archive_binary Trivy "$TRIVY_URL" "$TRIVY_ARCHIVE" "$TRIVY_SHA256" trivy
install_archive_binary Syft "$SYFT_URL" "$SYFT_ARCHIVE" "$SYFT_SHA256" syft
[ "$(trivy --version | awk '/^Version:/ {print $2; exit}')" = "$TRIVY_VERSION" ] ||
    fail "Installed Trivy version is incorrect"
[ "$(syft version | awk '/^Version:/ {print $2; exit}')" = "$SYFT_VERSION" ] ||
    fail "Installed Syft version is incorrect"

install -d -o root -g root -m 0700 "$RECEIPT_ROOT"
{
    printf 'trivy_version=%s\n' "$TRIVY_VERSION"
    printf 'trivy_url=%s\n' "$TRIVY_URL"
    printf 'trivy_sha256=%s\n' "$TRIVY_SHA256"
    printf 'syft_version=%s\n' "$SYFT_VERSION"
    printf 'syft_url=%s\n' "$SYFT_URL"
    printf 'syft_sha256=%s\n' "$SYFT_SHA256"
    printf 'installed_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
} >"$RECEIPT_ROOT/install-receipt.txt"
chmod 0600 "$RECEIPT_ROOT/install-receipt.txt"
printf 'Pinned V2 build tools installed and checksum-verified.\n'
