import pytest

from authgate import config
from authgate.adapters import background_worker as worker_module
from authgate.adapters.background_worker import RQBackgroundWorker
from authgate.domain.events import Event


class Queue:
    def __init__(self, error=None):
        self.error = error
        self.calls = []

    def enqueue(self, *args, **kwargs):
        if self.error:
            raise self.error
        self.calls.append((args, kwargs))


@pytest.fixture(autouse=True)
def operational_worker_audit(monkeypatch):
    monkeypatch.setattr(config, "OPERATIONAL_AUDIT_ENABLED", True)
    monkeypatch.setattr(config, "OPERATIONAL_AUDIT_WORKER_JOBS", True)


def test_background_job_queue_is_recorded_without_serializing_event(monkeypatch):
    emitted = []
    monkeypatch.setattr(
        worker_module,
        "emit_monitor_event",
        lambda **kwargs: emitted.append(kwargs),
    )
    queue = Queue()
    event = Event()

    RQBackgroundWorker(queue).queue_event_handler(event, "handler-key")

    assert len(queue.calls) == 1
    assert emitted[0]["event_type"] == "worker_job_queued"
    assert emitted[0]["target_id"] == str(event.event_id)
    assert emitted[0]["notify_discord"] is False


def test_background_job_queue_failure_is_recorded_and_reraised(monkeypatch):
    emitted = []
    monkeypatch.setattr(
        worker_module,
        "emit_monitor_event",
        lambda **kwargs: emitted.append(kwargs),
    )
    queue = Queue(RuntimeError("secret=raw-secret"))

    with pytest.raises(RuntimeError):
        RQBackgroundWorker(queue).queue_event_handler(Event(), "handler-key")

    assert emitted[0]["event_type"] == "worker_job_enqueue_failed"
    assert emitted[0]["severity"] == "critical"
    assert emitted[0]["metadata"]["exception_type"] == "RuntimeError"
    assert "raw-secret" not in str(emitted)
