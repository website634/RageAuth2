from dataclasses import dataclass
from typing import Any, Callable
from authgate.domain import events
from authgate.domain.commands import Command
from authgate.service_layer.interfaces import BackgroundWorker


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
        handler = self.command_handlers.get(type(cmd), None)
        if not handler:
            raise ValueError(f"No handler registered for command {type(cmd)}")
        rv = handler(cmd)
        if not isinstance(rv, EventAwareCommandResult):
            raise ValueError(
                f"Command handler {type(handler).__name__} did not return an EventAwareCommandResult"
            )
        if rv.events:
            for event in rv.events:
                event.correlation_id = cmd.correlation_id
                self._queue_event_handlers(event)
        return rv.result

    def _queue_event_handlers(self, event):
        handlers = self.event_handlers.get(type(event), {})
        for handler_key in handlers.keys():
            self.background_worker.queue_event_handler(event, handler_key)

    def run_event_handler(self, event, handler_key):
        handler = self.event_handlers.get(type(event), {}).get(handler_key, None)
        if not handler:
            raise ValueError(
                f"No handler registered for event type {type(event).__name__} and handler key {handler_key}"
            )
        handler(event)
