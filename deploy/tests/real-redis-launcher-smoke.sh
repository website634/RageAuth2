#!/bin/sh
set -eu

HERE="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
TEMP="$(mktemp -d "${TMPDIR:-/tmp}/rageauth-redis-launcher-smoke.XXXXXXXX")"
trap 'rm -f -- "$TEMP/docker" "$TEMP/calls"; rmdir "$TEMP"' EXIT

cat > "$TEMP/docker" <<'STUB'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"
case "$1 $2" in
    'context show') echo local-test ;;
    'context inspect') echo "$DOCKER_TEST_ENDPOINT" ;;
    '--context local-test')
        shift 2
        case "$1" in
            build)
                [ -z "${BUILDX_BUILDER+x}${BUILDKIT_HOST+x}" ]
                exit "${DOCKER_TEST_BUILD_EXIT:-0}"
                ;;
            run) exit "${DOCKER_TEST_RUN_EXIT:-0}" ;;
            image) [ "$2" = rm ] && [ "$#" = 3 ] ;;
            *) exit 97 ;;
        esac ;;
    *) exit 98 ;;
esac
STUB
chmod +x "$TEMP/docker"
export PATH="$TEMP:$PATH"
export DOCKER_CALL_LOG="$TEMP/calls"
unset DOCKER_HOST DOCKER_CONTEXT
export DOCKER_TEST_ENDPOINT=unix:///var/run/docker.sock

run_launcher() {
    sh "$HERE/run-real-redis-integration.sh"
}

check_tag() {
    image="$(sed -n 's/^--context local-test image rm //p' "$DOCKER_CALL_LOG")"
    case "$image" in rageauth-v2-real-redis-test:run-*) ;; *) exit 1 ;; esac
    grep -Fq -- "-t $image " "$DOCKER_CALL_LOG"
}

: > "$DOCKER_CALL_LOG"
BUILDX_BUILDER=ignored BUILDKIT_HOST=tcp://example.invalid:1234 run_launcher
check_tag
first_image="$image"
grep -Fq -- '--builder default' "$DOCKER_CALL_LOG"
grep -Fq -- "run --rm --network none --read-only" "$DOCKER_CALL_LOG"
grep -Fq -- " --memory 512m $image" "$DOCKER_CALL_LOG"

: > "$DOCKER_CALL_LOG"
result=0
DOCKER_TEST_BUILD_EXIT=23 run_launcher || result="$?"
[ "$result" = 23 ]
check_tag
[ "$image" != "$first_image" ]
if grep -q '^--context local-test run ' "$DOCKER_CALL_LOG"; then exit 1; fi

: > "$DOCKER_CALL_LOG"
result=0
DOCKER_TEST_RUN_EXIT=27 run_launcher || result="$?"
[ "$result" = 27 ]
check_tag

: > "$DOCKER_CALL_LOG"
if DOCKER_TEST_ENDPOINT=ssh://example.invalid run_launcher 2>/dev/null; then exit 1; fi
if grep -q '^--context ' "$DOCKER_CALL_LOG"; then exit 1; fi

: > "$DOCKER_CALL_LOG"
if DOCKER_HOST=tcp://example.invalid:2375 run_launcher 2>/dev/null; then exit 1; fi
[ ! -s "$DOCKER_CALL_LOG" ]

echo 'Redis launcher smoke checks passed.'
