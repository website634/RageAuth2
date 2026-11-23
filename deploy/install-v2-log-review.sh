#!/bin/sh
set -eu
umask 077

PRIMARY_ROOT="${V2_PRIMARY_ROOT:-/opt/rageauth-v2-isolated-rc7-final}"
COD_ROOT="${V2_COD_ROOT:-$PRIMARY_ROOT/applications/call-of-duty}"
SOURCE="${1:-$(dirname "$0")/v2_log_review.py}"
INSTALL_ROOT="/usr/local/libexec/rageauth-v2"
SCRIPT="$INSTALL_ROOT/v2_log_review.py"
CONFIG="/etc/rageauth-v2-log-review.json"
REPORT_ROOT="/var/log/rageauth-v2-review"
SERVICE="/etc/systemd/system/rageauth-v2-log-review.service"
TIMER="/etc/systemd/system/rageauth-v2-log-review.timer"
ROTATE="/etc/logrotate.d/rageauth-v2-control-audit"
BACKUP="/var/backups/rageauth-v2-log-review/$(date -u '+%Y%m%dT%H%M%SZ')"
SERVICE_ACCOUNT="rageauthv2"
SERVICE_UID=10001
SERVICE_GID=10001

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "Run this installer as root"
for command in awk cat date find getent groupadd install logrotate mktemp python3 rm sha256sum sort systemctl useradd; do
    command -v "$command" >/dev/null 2>&1 || fail "Missing command: $command"
done
[ -f "$SOURCE" ] && [ ! -L "$SOURCE" ] || fail "Review script is unavailable"
[ -d "$PRIMARY_ROOT" ] && [ ! -L "$PRIMARY_ROOT" ] || fail "Primary V2 root is unavailable"
[ -d "$COD_ROOT" ] && [ ! -L "$COD_ROOT" ] || fail "COD V2 root is unavailable"

named_group="$(getent group "$SERVICE_ACCOUNT" || true)"
numeric_group="$(getent group "$SERVICE_GID" || true)"
if [ -n "$named_group" ] && [ "$(printf '%s' "$named_group" | awk -F: '{print $3}')" -ne "$SERVICE_GID" ]; then
    fail "$SERVICE_ACCOUNT already names a different host group"
fi
if [ -z "$numeric_group" ]; then
    groupadd --system --gid "$SERVICE_GID" "$SERVICE_ACCOUNT"
fi
LOG_GROUP="$(getent group "$SERVICE_GID" | awk -F: '{print $1}')"
[ -n "$LOG_GROUP" ] || fail "Could not establish the V2 host log group"

named_user="$(getent passwd "$SERVICE_ACCOUNT" || true)"
numeric_user="$(getent passwd "$SERVICE_UID" || true)"
if [ -n "$named_user" ] && [ "$(printf '%s' "$named_user" | awk -F: '{print $3}')" -ne "$SERVICE_UID" ]; then
    fail "$SERVICE_ACCOUNT already names a different host user"
fi
if [ -z "$numeric_user" ]; then
    useradd --system --uid "$SERVICE_UID" --gid "$LOG_GROUP" \
        --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin \
        "$SERVICE_ACCOUNT"
fi
LOG_USER="$(getent passwd "$SERVICE_UID" | awk -F: '{print $1}')"
[ -n "$LOG_USER" ] || fail "Could not establish the V2 host log user"

install -d -o root -g root -m 0700 "$BACKUP" "$REPORT_ROOT"
for target in "$CONFIG" "$SERVICE" "$TIMER" "$ROTATE" "$SCRIPT"; do
    if [ -e "$target" ] || [ -L "$target" ]; then
        [ -f "$target" ] && [ ! -L "$target" ] || fail "Refusing to replace non-regular file: $target"
        install -o root -g root -m 0600 "$target" "$BACKUP/$(basename "$target")"
    fi
done

install -d -o root -g root -m 0755 "$INSTALL_ROOT"
install -o root -g root -m 0750 "$SOURCE" "$SCRIPT"

temporary="$(mktemp "${CONFIG}.tmp.XXXXXX")"
cat >"$temporary" <<EOF
{
  "instances": [
    {"name": "primary", "root": "$PRIMARY_ROOT"},
    {"name": "cod", "root": "$COD_ROOT"}
  ],
  "window_hours": 24,
  "retain_reports": 90
}
EOF
install -o root -g root -m 0600 "$temporary" "$CONFIG"
rm -f "$temporary"

temporary="$(mktemp "${ROTATE}.tmp.XXXXXX")"
cat >"$temporary" <<EOF
$PRIMARY_ROOT/logs/control/security-audit.log
$COD_ROOT/logs/control/security-audit.log {
    daily
    maxsize 64M
    rotate 30
    maxage 90
    missingok
    notifempty
    compress
    compressoptions -6
    create 0640 $LOG_USER $LOG_GROUP
}
EOF
install -o root -g root -m 0644 "$temporary" "$ROTATE"
rm -f "$temporary"

temporary="$(mktemp "${SERVICE}.tmp.XXXXXX")"
cat >"$temporary" <<EOF
[Unit]
Description=RageAuth V2 redacted daily log review
After=local-fs.target

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/usr/bin/python3 $SCRIPT --config $CONFIG --output-dir $REPORT_ROOT
NoNewPrivileges=true
PrivateDevices=true
PrivateTmp=true
ProtectClock=true
ProtectControlGroups=true
ProtectHome=true
ProtectHostname=true
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectSystem=strict
ReadWritePaths=$REPORT_ROOT /run/lock
RestrictAddressFamilies=AF_UNIX
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_DAC_READ_SEARCH
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
install -o root -g root -m 0644 "$temporary" "$SERVICE"
rm -f "$temporary"

temporary="$(mktemp "${TIMER}.tmp.XXXXXX")"
cat >"$temporary" <<'EOF'
[Unit]
Description=Schedule the RageAuth V2 redacted log review

[Timer]
OnCalendar=*-*-* 03:20:00 UTC
RandomizedDelaySec=10m
Persistent=true
AccuracySec=1m
Unit=rageauth-v2-log-review.service

[Install]
WantedBy=timers.target
EOF
install -o root -g root -m 0644 "$temporary" "$TIMER"
rm -f "$temporary"

python3 -m py_compile "$SCRIPT"
logrotate --debug "$ROTATE" >/dev/null
logrotate "$ROTATE"
systemctl daemon-reload
systemctl enable --now rageauth-v2-log-review.timer >/dev/null
systemctl start rageauth-v2-log-review.service
systemctl is-active --quiet rageauth-v2-log-review.timer || fail "Review timer is not active"
systemctl is-failed --quiet rageauth-v2-log-review.service && fail "Initial review failed"

latest="$(find "$REPORT_ROOT" -maxdepth 1 -type f -name 'v2-log-review-*.json' -printf '%T@ %p\n' | sort -nr | awk 'NR == 1 {print $2}')"
[ -n "$latest" ] && [ -s "$latest" ] || fail "Initial review report was not created"
sha256sum "$SCRIPT" "$CONFIG" "$SERVICE" "$TIMER" "$ROTATE" >"$BACKUP/installed-files.sha256"
chmod 0400 "$BACKUP/installed-files.sha256"

printf 'STATUS=installed\n'
printf 'REPORT=%s\n' "$latest"
printf 'BACKUP=%s\n' "$BACKUP"
