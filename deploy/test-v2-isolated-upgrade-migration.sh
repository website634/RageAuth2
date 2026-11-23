#!/bin/sh
set -eu
umask 077

upgrade_script="${1:?upgrade script path is required}"
[ -f "$upgrade_script" ] && [ ! -L "$upgrade_script" ] || {
    printf 'Upgrade script is unsafe\n' >&2
    exit 1
}

work="$(mktemp -d /tmp/rageauth-v2-migration-test.XXXXXX)"
cleanup() {
    case "$work" in
        /tmp/rageauth-v2-migration-test.*) rm -rf -- "$work" ;;
        *) printf 'Refusing unsafe migration-test cleanup\n' >&2 ;;
    esac
}
trap cleanup EXIT HUP INT TERM

awk '/^\[ "\$\(id -u\)"/ { exit } { print }' "$upgrade_script" \
    >"$work/functions.sh"
V2_RC6_RELEASE_ROOT=/opt/rageauth-v2-isolated-build/releases/test \
    . "$work/functions.sh"

ROOT="$work/root"
BACKUP="$ROOT/backups/test"
COMPOSE_ENV="$ROOT/.env.compose"
COMPOSE_FILE="$ROOT/docker-compose.v2-isolated.yml"
CONTROL_REDIS_RESTARTED=false
mkdir -p \
    "$ROOT/config" \
    "$ROOT/redis/control/config" \
    "$ROOT/offline" \
    "$ROOT/secrets/control" \
    "$BACKUP/migration"
printf '%s\n' 'ENVIRONMENT=production' >"$ROOT/config/backend.env"
printf '%s\n' \
    'user default off' \
    'user backend on >placeholder resetkeys ~* +@all -acl' \
    'user health on >placeholder resetkeys +ping' \
    >"$ROOT/redis/control/config/users.acl"
printf '%s\n' 'placeholder=true' >"$COMPOSE_ENV"
printf '%s\n' 'services: {}' >"$COMPOSE_FILE"

cp -p "$ROOT/config/backend.env" "$BACKUP/migration/backend.env"
cp -p "$ROOT/redis/control/config/users.acl" \
    "$BACKUP/migration/control-users.acl"
backup_optional_file monitoring-redis "$ROOT/offline/monitoring-redis"
backup_optional_file monitoring-config-encryption \
    "$ROOT/offline/monitoring-config-encryption"
backup_optional_file log-monitor-config-redis-url \
    "$ROOT/secrets/control/log-monitor-config-redis-url"
backup_optional_file log-monitor-config-encryption-key-b64 \
    "$ROOT/secrets/control/log-monitor-config-encryption-key-b64"

docker() {
    if [ "${1:-}" = inspect ]; then
        printf 'healthy\n'
    fi
    return 0
}

apply_monitoring_runtime_migration
apply_monitoring_runtime_migration
[ "$CONTROL_REDIS_RESTARTED" = true ]
[ "$(grep -c '^LOG_MONITOR_CONFIG_REDIS_URL_FILE=' \
    "$ROOT/config/backend.env")" -eq 1 ]
[ "$(grep -c '^LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64_FILE=' \
    "$ROOT/config/backend.env")" -eq 1 ]
[ "$(grep -c '^user monitoring ' \
    "$ROOT/redis/control/config/users.acl")" -eq 1 ]
[ "$(grep -c '^user backend ' \
    "$ROOT/redis/control/config/users.acl")" -eq 1 ]
grep '^user backend ' "$ROOT/redis/control/config/users.acl" |
    grep -Eq '(^| )resetchannels( |$)'
grep '^user backend ' "$ROOT/redis/control/config/users.acl" |
    grep -Eq '(^| )&rq:\*( |$)'
[ "$(grep '^user backend ' "$ROOT/redis/control/config/users.acl" |
    grep -o 'resetchannels' | wc -l | tr -d ' ')" -eq 1 ]
[ "$(grep '^user backend ' "$ROOT/redis/control/config/users.acl" |
    grep -o '&rq:\*' | wc -l | tr -d ' ')" -eq 1 ]
[ "$(wc -c <"$ROOT/offline/monitoring-redis" | tr -d ' ')" -eq 96 ]
[ "$(openssl base64 -A -d \
    -in "$ROOT/offline/monitoring-config-encryption" | wc -c | tr -d ' ')" \
    -eq 32 ]
cmp -s "$ROOT/offline/monitoring-config-encryption" \
    "$ROOT/secrets/control/log-monitor-config-encryption-key-b64"
grep -Eq \
    '^rediss://monitoring:[0-9a-f]{96}@redis-control-v2:6379/10\?' \
    "$ROOT/secrets/control/log-monitor-config-redis-url"
[ "$(stat -c '%u:%g:%a' "$ROOT/offline/monitoring-redis")" = 0:0:400 ]
[ "$(stat -c '%u:%g:%a' \
    "$ROOT/secrets/control/log-monitor-config-redis-url")" = 10001:10001:400 ]

cp -p "$BACKUP/migration/backend.env" "$ROOT/config/backend.env"
cp -p "$BACKUP/migration/control-users.acl" \
    "$ROOT/redis/control/config/users.acl"
restore_optional_file monitoring-redis "$ROOT/offline/monitoring-redis"
restore_optional_file monitoring-config-encryption \
    "$ROOT/offline/monitoring-config-encryption"
restore_optional_file log-monitor-config-redis-url \
    "$ROOT/secrets/control/log-monitor-config-redis-url"
restore_optional_file log-monitor-config-encryption-key-b64 \
    "$ROOT/secrets/control/log-monitor-config-encryption-key-b64"

for path in \
    "$ROOT/offline/monitoring-redis" \
    "$ROOT/offline/monitoring-config-encryption" \
    "$ROOT/secrets/control/log-monitor-config-redis-url" \
    "$ROOT/secrets/control/log-monitor-config-encryption-key-b64"
do
    [ ! -e "$path" ]
done
[ "$(grep -c '^LOG_MONITOR_CONFIG_' "$ROOT/config/backend.env" || true)" -eq 0 ]
[ "$(grep -c '^user monitoring ' \
    "$ROOT/redis/control/config/users.acl" || true)" -eq 0 ]
! grep '^user backend ' "$ROOT/redis/control/config/users.acl" |
    grep -Eq '(^| )resetchannels( |$)'
! grep '^user backend ' "$ROOT/redis/control/config/users.acl" |
    grep -Eq '(^| )&rq:\*( |$)'

printf 'V2 isolated upgrade migration test passed.\n'
