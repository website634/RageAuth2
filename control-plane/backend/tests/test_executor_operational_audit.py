from dataclasses import dataclass
from uuid import UUID

import pytest

from authgate import config
from authgate.domain.commands import Command
from authgate.service_layer import executor as executor_module
from authgate.service_layer.executor import EventAwareCommandResult, Executor


@dataclass
class ExampleCommand(Command):
    application_id: UUID
    license: str
    password: str


class BackgroundWorker:
    def queue_event_handler(self, _event, _handler_key):
        raise AssertionError("No event should be queued in this test")


@pytest.fixture(autouse=True)
def operational_audit_enabled(monkeypatch):
    monkeypatch.setattr(config, "OPERATIONAL_AUDIT_ENABLED", True)
    monkeypatch.setattr(config, "OPERATIONAL_AUDIT_COMMANDS", True)


def test_executor_records_command_start_and_completion_without_payloads(monkeypatch):
    emitted = []
    monkeypatch.setattr(
        executor_module,
        "emit_monitor_event",
        lambda **kwargs: emitted.append(kwargs),
    )
    command = ExampleCommand(
        application_id=UUID("715ee98d-a971-49e7-a933-8a43bfe8ee43"),
        license="raw-license",
        password="raw-password",
    )
    executor = Executor(
        {ExampleCommand: lambda _command: EventAwareCommandResult("ok", [])},
        {},
        BackgroundWorker(),
    )

    assert executor.handle(command) == "ok"
    assert [event["event_type"] for event in emitted] == [
        "command_started",
        "command_completed",
    ]
    serialized = str(emitted)
    assert "raw-license" not in serialized
    assert "raw-password" not in serialized
    assert emitted[1]["metadata"]["emitted_events"] == 0
    assert emitted[1]["notify_discord"] is False


def test_executor_records_failed_command_and_reraises(monkeypatch):
    emitted = []
    monkeypatch.setattr(
        executor_module,
        "emit_monitor_event",
        lambda **kwargs: emitted.append(kwargs),
    )
    command = ExampleCommand(
        application_id=UUID("715ee98d-a971-49e7-a933-8a43bfe8ee43"),
        license="raw-license",
        password="raw-password",
    )

    def fail(_command):
        raise RuntimeError("secret=raw-secret")

    executor = Executor(
        {ExampleCommand: fail},
        {},
        BackgroundWorker(),
    )
    with pytest.raises(RuntimeError):
        executor.handle(command)

    assert [event["event_type"] for event in emitted] == [
        "command_started",
        "command_failed",
    ]
    assert emitted[1]["severity"] == "critical"
    assert emitted[1]["metadata"]["exception_type"] == "RuntimeError"
    assert "raw-secret" not in str(emitted)
