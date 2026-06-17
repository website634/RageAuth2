from typing import Annotated
from fastapi import BackgroundTasks, Depends
from authgate.adapters.background_tasks import FastApiTaskBackend
from authgate.adapters.background_tasks import TaskBackend as _TaskBackend
from authgate.adapters.background_tasks.repository import (
    AbstractTaskRepository as _AbstractTaskRepository,
)
from authgate.adapters.temp_file_handler import TempFileHandler as _TempFileHandler
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWork as _SqlAlchemyUnitOfWork
from authgate.domain.protection.interfaces import FileCrypto as _FileCrypto
from authgate.domain.protection.interfaces import FileStorage as _FileStorage
from authgate.service_layer.executor import Executor as _Executor
from authgate.service_layer.interfaces import PasswordHasher as _PasswordHasher


def _executor():

    pass


def _sql_alchemy_unit_of_work():

    pass


def _password_hasher():

    pass


def _temp_file_handler():

    pass


def _task_repository():

    pass


def _file_crypto():

    pass


def _file_storage():

    pass


def _task_backend(background_tasks: BackgroundTasks):
    return FastApiTaskBackend(background_tasks=background_tasks)


Executor = Annotated[_Executor, Depends(_executor)]
SqlAlchemyUnitOfWork = Annotated[
    _SqlAlchemyUnitOfWork, Depends(_sql_alchemy_unit_of_work)
]
PasswordHasher = Annotated[_PasswordHasher, Depends(_password_hasher)]
TempFileHandler = Annotated[_TempFileHandler, Depends(_temp_file_handler)]
TaskBackend = Annotated[_TaskBackend, Depends(_task_backend)]
TaskRepository = Annotated[_AbstractTaskRepository, Depends(_task_repository)]
FileCrypto = Annotated[_FileCrypto, Depends(_file_crypto)]
FileStorage = Annotated[_FileStorage, Depends(_file_storage)]
