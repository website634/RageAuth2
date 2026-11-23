#!/bin/sh
set -eu
umask 077

CANDIDATE_ROOT="${V2_SOURCE_CANDIDATE_ROOT:-}"
EXPECTED_SHA256="${V2_SOURCE_ARCHIVE_SHA256:-}"
ARCHIVE_PATH="${V2_SOURCE_ARCHIVE_PATH:-}"
SOURCE_PARENT="${V2_SOURCE_PARENT:-/srv/rageauth-v2}"
SOURCE_ROOT="$SOURCE_PARENT/source"
ORIGIN_ROOT="${V2_LOCAL_GIT_ORIGIN:-/srv/git/rageauth-v2.git}"

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "Run this script as root"
for command in awk cp diff dirname find git grep install mktemp python3 rm sha256sum stat; do
    command -v "$command" >/dev/null 2>&1 || fail "Missing command: $command"
done
[ -n "$CANDIDATE_ROOT" ] || fail "V2_SOURCE_CANDIDATE_ROOT is required"
[ -n "$ARCHIVE_PATH" ] || fail "V2_SOURCE_ARCHIVE_PATH is required"
printf '%s' "$EXPECTED_SHA256" | grep -Eq '^[0-9a-f]{64}$' ||
    fail "V2_SOURCE_ARCHIVE_SHA256 is invalid"
[ -f "$ARCHIVE_PATH" ] && [ ! -L "$ARCHIVE_PATH" ] ||
    fail "Source archive is missing or is a symbolic link"
[ "$(stat -c %s "$ARCHIVE_PATH")" -le 67108864 ] ||
    fail "Source archive exceeds the 64 MiB review limit"
[ "$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')" = "$EXPECTED_SHA256" ] ||
    fail "Source archive checksum mismatch"
[ -f "$CANDIDATE_ROOT/gateway/Dockerfile" ] || fail "Candidate gateway is incomplete"
[ -f "$CANDIDATE_ROOT/gateway/pnpm-lock.yaml" ] || fail "Candidate lockfile is missing"
[ -d "$CANDIDATE_ROOT/gateway/src" ] || fail "Candidate source directory is missing"
[ -f "$CANDIDATE_ROOT/sdk/CMakeLists.txt" ] || fail "Candidate SDK project is incomplete"
[ -f "$CANDIDATE_ROOT/sdk/rageauth_loader_gateway_v2.hpp" ] || fail "Candidate SDK header is missing"
[ -f "$CANDIDATE_ROOT/sdk/scripts/build-production.ps1" ] || fail "Candidate SDK production build script is missing"
if find "$CANDIDATE_ROOT" -type l | grep -q .; then
    fail "Source candidates must not contain symbolic links"
fi
if find "$CANDIDATE_ROOT" -type f \
    \( -name '*.env' -o -name '*.pem' -o -name '*.key' -o -name 'id_ed25519*' \) |
    grep -q .
then
    fail "Source candidate contains a forbidden secret-bearing file type"
fi

TEMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEMP_ROOT"' EXIT HUP INT TERM
VERIFIED_ROOT="$TEMP_ROOT/verified"
install -d -m 0700 "$VERIFIED_ROOT"
python3 - "$ARCHIVE_PATH" "$VERIFIED_ROOT" <<'PY'
import pathlib
import shutil
import sys
import tarfile

archive = pathlib.Path(sys.argv[1])
destination = pathlib.Path(sys.argv[2])
seen: set[tuple[str, ...]] = set()
total_size = 0

with tarfile.open(archive, mode="r:*") as source:
    members = source.getmembers()
    if len(members) > 5000:
        raise SystemExit("Source archive contains too many entries")
    for member in members:
        if "\\" in member.name or "\x00" in member.name:
            raise SystemExit("Source archive contains an unsafe path")
        path = pathlib.PurePosixPath(member.name)
        parts = tuple(part for part in path.parts if part not in ("", "."))
        if not parts:
            if member.isdir():
                continue
            raise SystemExit("Source archive contains an invalid root entry")
        if path.is_absolute() or ".." in parts or parts[0] not in {"gateway", "sdk"}:
            raise SystemExit("Source archive path escaped the reviewed roots")
        if parts in seen:
            raise SystemExit("Source archive contains a duplicate path")
        seen.add(parts)
        target = destination.joinpath(*parts)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        if not member.isfile():
            raise SystemExit("Source archive contains a link or special file")
        if member.size < 0 or member.size > 16 * 1024 * 1024:
            raise SystemExit("Source archive member exceeds the 16 MiB review limit")
        total_size += member.size
        if total_size > 64 * 1024 * 1024:
            raise SystemExit("Extracted source exceeds the 64 MiB review limit")
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = source.extractfile(member)
        if payload is None:
            raise SystemExit("Source archive member could not be read")
        with payload, target.open("xb") as output:
            shutil.copyfileobj(payload, output, length=1024 * 1024)

required = (
    destination / "gateway" / "Dockerfile",
    destination / "gateway" / "pnpm-lock.yaml",
    destination / "gateway" / "src",
    destination / "sdk" / "CMakeLists.txt",
    destination / "sdk" / "rageauth_loader_gateway_v2.hpp",
    destination / "sdk" / "scripts" / "build-production.ps1",
)
if (
    not required[0].is_file()
    or not required[1].is_file()
    or not required[2].is_dir()
    or not all(path.is_file() for path in required[3:])
):
    raise SystemExit("Verified source archive is incomplete")
PY
diff -r "$CANDIDATE_ROOT" "$VERIFIED_ROOT" >/dev/null ||
    fail "Hashed source archive and candidate tree differ"
[ ! -e "$SOURCE_ROOT" ] || fail "Isolated source already exists: $SOURCE_ROOT"
[ ! -e "$ORIGIN_ROOT" ] || fail "Local Git origin already exists: $ORIGIN_ROOT"

install -d -m 0750 "$SOURCE_PARENT"
install -d -m 0750 "$(dirname "$ORIGIN_ROOT")"
cp -a --no-preserve=ownership "$VERIFIED_ROOT" "$SOURCE_ROOT"
find "$SOURCE_ROOT" -type d -exec chmod 0750 {} +
find "$SOURCE_ROOT" -type f -exec chmod 0640 {} +
git -C "$SOURCE_ROOT" init -b main
git -C "$SOURCE_ROOT" config user.name 'RageAuth Release Builder'
git -C "$SOURCE_ROOT" config user.email 'release-builder@localhost'
git -C "$SOURCE_ROOT" add --all
git -C "$SOURCE_ROOT" commit -m 'RageAuth V2 single-host release candidate'
git clone --bare "$SOURCE_ROOT" "$ORIGIN_ROOT"
git -C "$SOURCE_ROOT" remote add origin "file://$ORIGIN_ROOT"
git -C "$SOURCE_ROOT" push -u origin main
git -C "$SOURCE_ROOT" status --porcelain | grep -q . &&
    fail "Prepared source repository is not clean"
printf 'Isolated local source repository prepared at %s\n' "$SOURCE_ROOT"
printf 'No external source-control account was used.\n'
