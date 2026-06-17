from datetime import UTC, datetime
from enum import Enum
from uuid import UUID, uuid4
from pydantic import TypeAdapter
from pydantic_core import to_jsonable_python
from authgate.domain.commands import Command
from authgate.domain.protection import commands as protection_commands

COMMAND_REGISTRY = {
    "BulkAdjustMemberships": protection_commands.BulkAdjustMemberships,
    "BulkDeleteUsers": protection_commands.BulkDeleteUsers,
    "BulkSetUserVariable": protection_commands.BulkSetUserVariable,
    "BulkDeleteUserVariable": protection_commands.BulkDeleteUserVariable,
    "BulkDeleteLicenses": protection_commands.BulkDeleteLicenses,
    "BulkDeleteBans": protection_commands.BulkDeleteBans,
    "GenerateLicensesInBulk": protection_commands.GenerateLicensesInBulk,
    "ProcessFile": protection_commands.ProcessFile,
}


def get_command_class(type_name):
    if type_name not in COMMAND_REGISTRY:
        raise ValueError(f"Unknown command type: {type_name}")
    return COMMAND_REGISTRY[type_name]


class TaskStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Task:
    def __init__(
        self,
        id,
        type,
        command_data,
        status,
        created_at,
        updated_at,
        started_at=None,
        finished_at=None,
        error=None,
        result=None,
        visible_to_user=True,
    ):
        self.id = id
        self.type = type
        self.command_data = command_data
        self.status = status
        self.created_at = created_at
        self.updated_at = updated_at
        self.started_at = started_at
        self.finished_at = finished_at
        self.error = error
        self.result = result
        self.visible_to_user = visible_to_user

    @property
    def command(self):
        command_class = get_command_class(self.type)
        adapter = TypeAdapter(command_class)
        return adapter.validate_python(self.command_data)

    def mark_as_running(self):
        self.status = TaskStatus.RUNNING
        self.started_at = datetime.now(UTC)
        self.updated_at = self.started_at
        self.visible_to_user = True

    def mark_as_completed(self, result=None):
        self.status = TaskStatus.COMPLETED
        self.finished_at = datetime.now(UTC)
        self.updated_at = self.finished_at
        self.visible_to_user = True
        if result is not None:
            self.result = to_jsonable_python(result)
        else:
            self.result = None

    def mark_as_failed(self, error):
        self.status = TaskStatus.FAILED
        self.error = error
        self.visible_to_user = True
        self.finished_at = datetime.now(UTC)
        self.updated_at = self.finished_at

    def dismiss(self):
        self.visible_to_user = False
        self.updated_at = datetime.now(UTC)


def task_factory(command):
    type_name = command.__class__.__name__
    if type_name not in COMMAND_REGISTRY:
        raise ValueError(f"Command type '{type_name}' is not registered")
    adapter = TypeAdapter(type(command))
    command_data = adapter.dump_python(command, mode="json")
    created_at = datetime.now(UTC)
    return Task(
        id=uuid4(),
        type=type_name,
        command_data=command_data,
        status=TaskStatus.PENDING,
        created_at=created_at,
        updated_at=created_at,
        visible_to_user=True,
    )
