import time

from rq import Queue, Retry
from authgate import config
from authgate.domain import events
from authgate.monitoring import (
    emit_monitor_event,
    exception_metadata,
    install_operational_log_handler,
)
from authgate.monitoring.security_audit_file import initialize_security_audit_file
from authgate.service_layer.interfaces import BackgroundWorker


class NoopBackgroundWorker(BackgroundWorker):
    def queue_event_handler(self, event, handler_key):
        pass


class SyncBackgroundWorker(BackgroundWorker):
    def __init__(self):
        self.executor = None

    def queue_event_handler(self, event, handler_key):
        if self.executor is None:
            raise RuntimeError("Executor not set on SyncBackgroundWorker")
        self.executor.run_event_handler(event, handler_key)


class RQBackgroundWorker(BackgroundWorker):
    def __init__(self, rq):
        self.rq = rq

    def queue_event_handler(self, event, handler_key):
        try:
            self.rq.enqueue(
                _worker_handle_event,
                event,
                handler_key,
                job_id=str(event.event_id),
                retry=Retry(max=5, interval=[10, 30, 60, 120, 300]),
                job_timeout=300,
                result_ttl=0,
                failure_ttl=365 * 24 * 3600,
            )
        except Exception as error:
            _record_job_event(
                event,
                handler_key,
                event_type="worker_job_enqueue_failed",
                code="worker_job_enqueue_failed",
                message="A background event handler job could not be queued.",
                severity="critical",
                metadata=exception_metadata(error),
                service_name=config.LOG_MONITOR_SERVICE_NAME,
                notify_discord=True,
            )
            raise
        _record_job_event(
            event,
            handler_key,
            event_type="worker_job_queued",
            code="worker_job_queued",
            message="A background event handler job was queued.",
            service_name=config.LOG_MONITOR_SERVICE_NAME,
        )


def _worker_handle_event(event, handler_key):
    from authgate.adapters.orm import start_mappers
    from authgate.entrypoints.background_worker import container

    initialize_security_audit_file()
    install_operational_log_handler(
        service_name="rageauth-worker",
        source="worker",
    )
    started_at = time.perf_counter()
    _record_job_event(
        event,
        handler_key,
        event_type="worker_job_started",
        code="worker_job_started",
        message="A background event handler job started.",
        service_name="rageauth-worker",
    )
    try:
        start_mappers()
        executor = container.executor_factory()
        executor.run_event_handler(event, handler_key)
    except Exception as error:
        _record_job_event(
            event,
            handler_key,
            event_type="worker_job_failed",
            code="worker_job_failed",
            message="A background event handler job failed.",
            severity="critical",
            metadata={
                "duration_ms": _duration_ms(started_at),
                **exception_metadata(error),
            },
            service_name="rageauth-worker",
            notify_discord=True,
        )
        raise
    _record_job_event(
        event,
        handler_key,
        event_type="worker_job_completed",
        code="worker_job_completed",
        message="A background event handler job completed.",
        metadata={"duration_ms": _duration_ms(started_at)},
        service_name="rageauth-worker",
    )


def _record_job_event(
    event,
    handler_key,
    *,
    event_type,
    code,
    message,
    service_name,
    severity="info",
    metadata=None,
    notify_discord=False,
):
    if not config.OPERATIONAL_AUDIT_ENABLED or not config.OPERATIONAL_AUDIT_WORKER_JOBS:
        return
    emit_monitor_event(
        event_type=event_type,
        code=code,
        message=message,
        severity=severity,
        application_id=_safe_identifier(getattr(event, "application_id", None)),
        target_type="background_job",
        target_id=_safe_identifier(getattr(event, "event_id", None)),
        metadata={
            "domain_event": type(event).__name__,
            "handler_key": str(handler_key)[:160],
            "correlation_id": _safe_identifier(getattr(event, "correlation_id", None)),
            **(metadata or {}),
        },
        notify_discord=notify_discord,
        service_name=service_name,
    )


def _safe_identifier(value):
    return str(value)[:160] if value is not None else None


def _duration_ms(started_at):
    return round((time.perf_counter() - started_at) * 1000, 3)
