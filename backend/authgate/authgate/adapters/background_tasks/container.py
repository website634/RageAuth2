from typing import Callable
import redis
from rq import Queue
from sqlalchemy import create_engine
from sqlalchemy.orm.session import sessionmaker
from authgate import config
from authgate.adapters.background_tasks.repository import (
    AbstractTaskRepository,
    SQLAlchemyTaskRepository,
)
from authgate.adapters.background_worker import RQBackgroundWorker
from authgate.adapters.file_crypto import CryptographyFileCrypto
from authgate.adapters.file_storage import LocalFileStorage
from authgate.adapters.password_hasher import PasslibHasher
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.entrypoints import bootstrap
from authgate.service_layer.executor import Executor

__all__ = ["container"]


class Container:
    def __init__(self, executor_factory, task_repository_factory):
        self.executor_factory = executor_factory
        self.task_repository_factory = task_repository_factory


engine = create_engine(config.DATABASE_URI, echo=config.DATABASE_ECHO)
session_factory = sessionmaker(engine)
redis_client = redis.from_url(config.REDIS_URL)
container = Container(
    executor_factory=lambda: bootstrap.bootstrap(
        uow_factory=SqlAlchemyUnitOfWorkFactory(session_factory, redis_client),
        password_hasher=PasslibHasher(),
        file_storage=LocalFileStorage(config.LOCAL_FILE_STORAGE_PATH),
        file_crypto=CryptographyFileCrypto(),
        signature_provider=None,
        nonce_manager=None,
        background_worker=RQBackgroundWorker(
            Queue(connection=redis.from_url(config.EVENT_QUEUE_REDIS_URL))
        ),
    ),
    task_repository_factory=lambda: SQLAlchemyTaskRepository(session_factory),
)
