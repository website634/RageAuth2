from __future__ import annotations

import json
import logging
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any

from authgate import config

logger = logging.getLogger(__name__)

_FILE_MODE = 0o640
_DIRECTORY_MODE = 0o750
_MAX_LINE_BYTES = 16 * 1024
_warning_lock = threading.Lock()
_last_warning_at = 0.0


def initialize_security_audit_file() -> None:
    path = _configured_path()
    if path is None:
        if config.SECURITY_AUDIT_LOG_REQUIRED:
            raise RuntimeError(
                "SECURITY_AUDIT_LOG_PATH is required when "
                "SECURITY_AUDIT_LOG_REQUIRED is true"
            )
        return

    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=_DIRECTORY_MODE)
        descriptor = _open_append_only(path)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, _FILE_MODE)
            else:
                os.chmod(path, _FILE_MODE)
        finally:
            os.close(descriptor)
    except OSError as exc:
        if config.SECURITY_AUDIT_LOG_REQUIRED:
            raise RuntimeError(f"Security audit log is not writable: {path}") from exc
        _warn("Security audit file is disabled", exc)


def write_security_audit_record(
    record: dict[str, Any],
    *,
    service_name: str,
    source: str,
) -> None:
    path = _configured_path()
    if path is None:
        return

    metadata = record.get("metadata")
    status_code = metadata.get("status_code") if isinstance(metadata, dict) else None
    file_record = {
        **record,
        "schema": "rageauth.security_event.v1",
        "service": service_name,
        "source": source,
        "outcome": _outcome(record),
        "status_code": status_code,
    }
    line = (
        json.dumps(
            file_record,
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=True,
        ).encode("utf-8")
        + b"\n"
    )
    if len(line) > _MAX_LINE_BYTES:
        file_record["message"] = str(file_record.get("message", ""))[:256]
        file_record["user_agent"] = None
        file_record["metadata"] = {"truncated": True}
        line = (
            json.dumps(
                file_record,
                separators=(",", ":"),
                sort_keys=True,
                ensure_ascii=True,
            ).encode("utf-8")
            + b"\n"
        )

    try:
        descriptor = _open_append_only(path)
        try:
            written = os.write(descriptor, line)
            if written != len(line):
                raise OSError("Security audit event was only partially written")
        finally:
            os.close(descriptor)
    except OSError as exc:
        _warn("Failed to append security audit event", exc)


def _configured_path() -> Path | None:
    raw_path = config.SECURITY_AUDIT_LOG_PATH.strip()
    if not raw_path:
        return None
    path = Path(raw_path)
    if not path.is_absolute():
        raise RuntimeError("SECURITY_AUDIT_LOG_PATH must be an absolute path")
    return path


def _outcome(record: dict[str, Any]) -> str:
    event_type = str(record.get("event_type", "")).lower()
    severity = str(record.get("severity", "")).lower()
    metadata = record.get("metadata")
    status_code = metadata.get("status_code") if isinstance(metadata, dict) else None
    if isinstance(status_code, int) and status_code >= 500:
        return "error"
    if isinstance(status_code, int) and status_code >= 400:
        return "rejected"
    if "succeeded" in event_type or "completed" in event_type:
        return "success"
    if event_type == "audit_action":
        return "action"
    if severity == "critical" or "server_error" in event_type:
        return "error"
    if "rejected" in event_type or "failed" in event_type:
        return "rejected"
    return "observed"


def _open_append_only(path: Path) -> int:
    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, _FILE_MODE)
    mode = os.fstat(descriptor).st_mode
    if not stat.S_ISREG(mode):
        os.close(descriptor)
        raise OSError("Security audit log target is not a regular file")
    return descriptor


def _warn(message: str, exc: BaseException) -> None:
    global _last_warning_at
    now = time.monotonic()
    with _warning_lock:
        if now - _last_warning_at < 30:
            return
        _last_warning_at = now
    logger.warning("%s: %s", message, type(exc).__name__)
