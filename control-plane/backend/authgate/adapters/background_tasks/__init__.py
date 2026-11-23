import abc
from typing import Callable
from uuid import UUID
from fastapi import BackgroundTasks
from authgate.domain.commands import Command
from .container import container
from .model import Task
from .repository import AbstractTaskRepository


class TaskBackend(abc.ABC):
    @abc.abstractmethod
    def submit(self, func, task): ...
class FastApiTaskBackend(TaskBackend):
    def __init__(self, background_tasks):
        self.background_tasks = background_tasks

    def submit(self, func, task):
        self.background_tasks.add_task(func, task)


def _task_wrapper(task):
    task_repo = container.task_repository_factory()
    executor = container.executor_factory()
    with task_repo:
        try:
            task.mark_as_running()
            task_repo.add(task)
            task_repo.commit()
            result = executor.handle(task.command)
            task.mark_as_completed(result)
            task_repo.add(task)
            task_repo.commit()
        except Exception as e:
            task.mark_as_failed(str(e))
            task_repo.add(task)
            task_repo.commit()
            raise


def run_task(task, task_backend):
    task_backend.submit(_task_wrapper, task)


def create_and_run_task(command, task_backend, task_repository):
    from . import model as background_tasks_model

    task = background_tasks_model.task_factory(command)
    with task_repository:
        task_repository.add(task)
        task_repository.commit()
    run_task(task, task_backend)
    return task


def dismiss_task(task_id, task_repository):
    with task_repository:
        task = task_repository.get(task_id)
        if task is None:
            raise ValueError(f"Task with id {task_id} not found")
        task.dismiss()
        task_repository.add(task)
        task_repository.commit()
        return task
