from __future__ import annotations

import redis
from rq import Queue, Worker

from authgate import config
from authgate.monitoring import (
    emit_monitor_event,
    exception_metadata,
    install_operational_log_handler,
)
from authgate.monitoring.security_audit_file import initialize_security_audit_file


def main() -> int:
    config.validate_security_config()
    initialize_security_audit_file()
    install_operational_log_handler(
        service_name="rageauth-worker",
        source="worker",
    )
    connection = redis.from_url(config.EVENT_QUEUE_REDIS_URL)
    worker = Worker(
        [Queue(connection=connection)],
        connection=connection,
        log_job_description=False,
    )
    emit_monitor_event(
        event_type="service_lifecycle",
        code="worker_started",
        message="The RageAuth background worker started.",
        notify_discord=False,
        service_name="rageauth-worker",
    )
    try:
        worker.work(
            with_scheduler=True,
            logging_level=config.OPERATIONAL_AUDIT_LOG_LEVEL,
        )
    except KeyboardInterrupt:
        return 0
    except Exception as error:
        emit_monitor_event(
            event_type="service_lifecycle",
            code="worker_failed",
            message="The RageAuth background worker stopped unexpectedly.",
            severity="critical",
            metadata=exception_metadata(error),
            notify_discord=True,
            service_name="rageauth-worker",
        )
        raise
    finally:
        emit_monitor_event(
            event_type="service_lifecycle",
            code="worker_stopped",
            message="The RageAuth background worker stopped.",
            notify_discord=False,
            service_name="rageauth-worker",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
