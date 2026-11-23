from __future__ import annotations

import hashlib
import logging
import re
import secrets
import threading
import traceback
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from authgate import config
from authgate.monitoring.security_audit_file import write_security_audit_record

_operation_context: ContextVar[dict[str, str]] = ContextVar(
    "rageauth_operation_context",
    default={},
)
_handler_guard = threading.local()
_SENSITIVE_VALUE = re.compile(
    r"(?i)((?:password|secret|token|authorization|cookie|api[_ -]?key|"
    r"signing[_ -]?key|proof|webhook|license|hwid|hardware|gpu[_ -]?id)"
    r"\s*[:=]\s*)[^\s,;]+"
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_WEBHOOK = re.compile(
    r"(?i)https://(?:[^\s/]+\.)?discord(?:app)?\.com/api/webhooks/[^\s]+"
)


def bind_operation_context(**values: str | None) -> Token:
    context = {
        key: str(value)[:500]
        for key, value in values.items()
        if value is not None and str(value)
    }
    return _operation_context.set(context)


def reset_operation_context(token: Token) -> None:
    _operation_context.reset(token)


def current_operation_context() -> dict[str, str]:
    return dict(_operation_context.get())


def current_request_id() -> str | None:
    return _operation_context.get().get("request_id")


def install_operational_log_handler(
    *,
    service_name: str,
    source: str,
) -> None:
    if not config.OPERATIONAL_AUDIT_ENABLED:
        return

    level = getattr(logging, config.OPERATIONAL_AUDIT_LOG_LEVEL, logging.INFO)
    root_logger = logging.getLogger()
    if not _has_handler(root_logger, service_name, source):
        handler = StructuredOperationalLogHandler(service_name, source)
        handler.setLevel(level)
        root_logger.addHandler(handler)
        if root_logger.level == logging.NOTSET or root_logger.level > level:
            root_logger.setLevel(level)

    for logger_name in ("uvicorn", "uvicorn.error", "rq", "rq.worker"):
        named_logger = logging.getLogger(logger_name)
        if named_logger.propagate or _has_handler(
            named_logger,
            service_name,
            source,
        ):
            continue
        handler = StructuredOperationalLogHandler(service_name, source)
        handler.setLevel(level)
        named_logger.addHandler(handler)


class StructuredOperationalLogHandler(logging.Handler):
    def __init__(self, service_name: str, source: str):
        super().__init__()
        self.service_name = service_name
        self.source = source
        self.rageauth_operational_handler = True

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(_handler_guard, "active", False) or _skip_record(record):
            return
        _handler_guard.active = True
        try:
            context = current_operation_context()
            metadata: dict[str, Any] = {
                "logger": _safe_text(record.name, 160),
                "module": _safe_text(record.module, 120),
                "function": _safe_text(record.funcName, 160),
                "line": record.lineno,
                "process_id": record.process,
                "thread_name": _safe_text(record.threadName, 120),
            }
            if record.exc_info:
                metadata.update(exception_metadata(record.exc_info[1]))

            severity = _severity(record.levelno)
            write_security_audit_record(
                {
                    "event_id": secrets.token_urlsafe(12),
                    "event_type": (
                        "application_error"
                        if record.levelno >= logging.ERROR
                        else (
                            "application_warning"
                            if record.levelno >= logging.WARNING
                            else "application_log"
                        )
                    ),
                    "code": f"python_log_{record.levelname.lower()}",
                    "message": _safe_text(record.getMessage(), 2000),
                    "severity": severity,
                    "occurred_at": datetime.fromtimestamp(
                        record.created,
                        tz=UTC,
                    )
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "request_id": context.get("request_id"),
                    "method": context.get("method"),
                    "path": context.get("path"),
                    "metadata": metadata,
                },
                service_name=self.service_name,
                source=self.source,
            )
        except Exception:
            # Logging must never interrupt authentication or worker execution.
            return
        finally:
            _handler_guard.active = False


def exception_metadata(exception: BaseException | None) -> dict[str, Any]:
    if exception is None:
        return {}
    frames = traceback.extract_tb(exception.__traceback__)[-12:]
    safe_frames = [
        {
            "file": _safe_frame_path(frame.filename),
            "function": _safe_text(frame.name, 160),
            "line": frame.lineno,
        }
        for frame in frames
    ]
    fingerprint_source = "|".join(
        [type(exception).__name__]
        + [
            f"{frame['file']}:{frame['function']}:{frame['line']}"
            for frame in safe_frames
        ]
    )
    return {
        "exception_type": _safe_text(type(exception).__name__, 160),
        "exception_fingerprint": hashlib.sha256(
            fingerprint_source.encode("utf-8")
        ).hexdigest()[:16],
        "stack": safe_frames,
    }


def _has_handler(
    logger: logging.Logger,
    service_name: str,
    source: str,
) -> bool:
    return any(
        getattr(handler, "rageauth_operational_handler", False)
        and getattr(handler, "service_name", None) == service_name
        and getattr(handler, "source", None) == source
        for handler in logger.handlers
    )


def _skip_record(record: logging.LogRecord) -> bool:
    if record.name == "uvicorn.access":
        return True
    return str(record.msg).startswith("rageauth_monitor_event")


def _severity(level: int) -> str:
    if level >= logging.ERROR:
        return "critical"
    if level >= logging.WARNING:
        return "warning"
    return "info"


def _safe_frame_path(value: str) -> str:
    parts = Path(value).parts[-4:]
    return _safe_text("/".join(parts), 300)


def _safe_text(value: Any, max_length: int) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    text = _WEBHOOK.sub("[REDACTED_WEBHOOK]", text)
    text = _BEARER.sub("Bearer [REDACTED]", text)
    text = _SENSITIVE_VALUE.sub(r"\1[REDACTED]", text)
    text = "".join(character if character.isprintable() else " " for character in text)
    return (text.strip() or "n/a")[:max_length]
