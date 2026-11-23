#!/bin/sh
set -eu

REPOSITORY_ROOT="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
if [ -n "${DOCKER_HOST:-}" ]; then
    echo 'Unset DOCKER_HOST and select a local Docker context for this test.' >&2
    exit 1
fi

CONTEXT="$(docker context show)"
ENDPOINT="$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$CONTEXT")"
case "$ENDPOINT" in
    unix://*|npipe://*) ;;
    *)
        echo 'The Redis integration test requires a local Docker engine.' >&2
        exit 1
        ;;
esac

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rageauth-redis-test.XXXXXXXX")"
IMAGE="rageauth-v2-real-redis-test:run-${RUN_DIR##*.}"

cleanup() {
    docker --context "$CONTEXT" image rm "$IMAGE" >/dev/null 2>&1 || true
    rmdir "$RUN_DIR"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

unset BUILDX_BUILDER BUILDKIT_HOST
docker --context "$CONTEXT" build --builder default --pull=false --no-cache \
    -f "$REPOSITORY_ROOT/gateway/Dockerfile.real-redis-test" \
    -t "$IMAGE" \
    "$REPOSITORY_ROOT/gateway"
docker --context "$CONTEXT" run --rm \
    --network none \
    --read-only \
    --tmpfs /tmp:size=64m,noexec,nosuid,nodev,mode=1777 \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --pids-limit 128 \
    --memory 512m \
    "$IMAGE"
