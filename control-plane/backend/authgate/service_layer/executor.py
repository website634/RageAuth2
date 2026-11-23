import re
import time
from dataclasses import dataclass
from typing import Any

from authgate import config
from authgate.domain import events
from authgate.monitoring import (
    current_request_id,
    emit_monitor_event,
    exception_metadata,
)


@dataclass
class EventAwareCommandResult:
    result: Any
    events: list[events.Event]


class Executor:
    def __init__(self, command_handlers, event_handlers, background_worker):
        self.command_handlers = command_handlers
        self.event_handlers = event_handlers
        self.background_worker = background_worker

    def handle(self, cmd):
        started_at = time.perf_counter()
        command_name = type(cmd).__name__
        self._record_command(
            cmd,
            event_type="command_started",
            code=f"command_{_snake_case(command_name)}_started",
            message=f"The {command_name} command started.",
        )

        handler = self.command_handlers.get(type(cmd), None)
        if not handler:
            error = ValueError(f"No handler registered for command {type(cmd)}")
            self._record_command_failure(cmd, command_name, started_at, error)
            raise error

        try:
            rv = handler(cmd)
            if not isinstance(rv, EventAwareCommandResult):
                raise ValueError(
                    f"Command handler {type(handler).__name__} did not return an "
                    "EventAwareCommandResult"
                )
            for event in rv.events:
                event.correlation_id = cmd.correlation_id
                self._queue_event_handlers(event)
        except Exception as error:
            self._record_command_failure(cmd, command_name, started_at, error)
            raise

        self._record_command(
            cmd,
            event_type="command_completed",
            code=f"command_{_snake_case(command_name)}_completed",
            message=f"The {command_name} command completed.",
            metadata={
                "duration_ms": _duration_ms(started_at),
                "emitted_events": len(rv.events),
            },
        )
        return rv.result

    def _record_command_failure(self, cmd, command_name, started_at, error):
        self._record_command(
            cmd,
            event_type="command_failed",
            code=f"command_{_snake_case(command_name)}_failed",
            message=f"The {command_name} command failed.",
            severity=(
                "warning"
                if type(error).__module__.startswith("authgate")
                else "critical"
            ),
            metadata={
                "duration_ms": _duration_ms(started_at),
                **exception_metadata(error),
            },
        )

    def _record_command(
        self,
        cmd,
        *,
        event_type,
        code,
        message,
        severity="info",
        metadata=None,
    ):
        if (
            not config.OPERATIONAL_AUDIT_ENABLED
            or not config.OPERATIONAL_AUDIT_COMMANDS
        ):
            return
        target_type, target_id = _command_target(cmd)
        emit_monitor_event(
            event_type=event_type,
            code=code,
            message=message,
            severity=severity,
            request_id=current_request_id(),
            application_id=_safe_identifier(getattr(cmd, "application_id", None)),
            target_type=target_type,
            target_id=target_id,
            metadata={
                "command": type(cmd).__name__,
                "correlation_id": _safe_identifier(
                    getattr(cmd, "correlation_id", None)
                ),
                **(metadata or {}),
            },
            notify_discord=False,
        )

    def _queue_event_handlers(self, event):
        handlers = self.event_handlers.get(type(event), {})
        for handler_key in handlers.keys():
            self.background_worker.queue_event_handler(event, handler_key)

    def run_event_handler(self, event, handler_key):
        started_at = time.perf_counter()
        event_name = type(event).__name__
        _record_event_handler(
            event,
            handler_key,
            event_type="event_handler_started",
            code=f"event_handler_{_snake_case(event_name)}_started",
            message=f"The {event_name} event handler started.",
        )

        handler = self.event_handlers.get(type(event), {}).get(handler_key, None)
        if not handler:
            error = ValueError(
                f"No handler registered for event type {event_name} and handler key "
                f"{handler_key}"
            )
            _record_event_handler_failure(
                event,
                handler_key,
                event_name,
                started_at,
                error,
            )
            raise error

        try:
            handler(event)
        except Exception as error:
            _record_event_handler_failure(
                event,
                handler_key,
                event_name,
                started_at,
                error,
            )
            raise

        _record_event_handler(
            event,
            handler_key,
            event_type="event_handler_completed",
            code=f"event_handler_{_snake_case(event_name)}_completed",
            message=f"The {event_name} event handler completed.",
            metadata={"duration_ms": _duration_ms(started_at)},
        )


def _record_event_handler_failure(
    event,
    handler_key,
    event_name,
    started_at,
    error,
):
    _record_event_handler(
        event,
        handler_key,
        event_type="event_handler_failed",
        code=f"event_handler_{_snake_case(event_name)}_failed",
        message=f"The {event_name} event handler failed.",
        severity="critical",
        metadata={
            "duration_ms": _duration_ms(started_at),
            **exception_metadata(error),
        },
    )


def _record_event_handler(
    event,
    handler_key,
    *,
    event_type,
    code,
    message,
    severity="info",
    metadata=None,
):
    if not config.OPERATIONAL_AUDIT_ENABLED or not config.OPERATIONAL_AUDIT_WORKER_JOBS:
        return
    emit_monitor_event(
        event_type=event_type,
        code=code,
        message=message,
        severity=severity,
        application_id=_safe_identifier(getattr(event, "application_id", None)),
        target_type="domain_event",
        target_id=_safe_identifier(getattr(event, "event_id", None)),
        metadata={
            "domain_event": type(event).__name__,
            "handler_key": str(handler_key)[:160],
            "correlation_id": _safe_identifier(getattr(event, "correlation_id", None)),
            **(metadata or {}),
        },
        notify_discord=False,
        service_name="rageauth-worker",
    )


def _command_target(cmd):
    for attribute, target_type in (
        ("license_id", "license"),
        ("user_id", "user"),
        ("ban_id", "ban"),
        ("file_id", "file"),
        ("application_id", "application"),
        ("id", "object"),
    ):
        value = getattr(cmd, attribute, None)
        if value is not None:
            return target_type, _safe_identifier(value)
    return "command", _safe_identifier(getattr(cmd, "correlation_id", None))


def _safe_identifier(value):
    return str(value)[:160] if value is not None else None


def _duration_ms(started_at):
    return round((time.perf_counter() - started_at) * 1000, 3)


def _snake_case(value):
    return re.sub(r"(?<!^)(?=[A-Z])", "_", value).lower()
