from rq import Queue, Retry
from authgate.domain import events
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


def _worker_handle_event(event, handler_key):
    from authgate.adapters.orm import start_mappers
    from authgate.entrypoints.background_worker import container

    start_mappers()
    executor = container.executor_factory()
    executor.run_event_handler(event, handler_key)
