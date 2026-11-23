import redis
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm.session import sessionmaker
from authgate import config
from authgate.adapters.background_worker import NoopBackgroundWorker
from authgate.adapters.file_crypto import CryptographyFileCrypto
from authgate.adapters.file_storage import LocalFileStorage
from authgate.adapters.orm import start_mappers
from authgate.adapters.password_hasher import PasslibHasher
from authgate.adapters.unit_of_work import (
    SqlAlchemyUnitOfWork,
    SqlAlchemyUnitOfWorkFactory,
)
from authgate.entrypoints import bootstrap

_engine = None
_session_factory = None
_redis_client = None


def _get_or_create_database_components():
    global _engine, _session_factory, _redis_client
    if _engine is None or _session_factory is None or _redis_client is None:
        _engine = create_engine(config.DATABASE_URI, echo=config.DATABASE_ECHO)
        _session_factory = sessionmaker(_engine, expire_on_commit=False)
        _redis_client = redis.from_url(config.REDIS_URL)
        start_mappers()
    return _engine, _session_factory, _redis_client


def setup_database():
    return _get_or_create_database_components()


def get_session():
    _, session_factory, _ = setup_database()
    return session_factory()


def uow_factory():
    _, session_factory, redis_client = setup_database()
    return SqlAlchemyUnitOfWork(session_factory, redis_client)


def uow_factory_factory():
    _, session_factory, redis_client = setup_database()
    return SqlAlchemyUnitOfWorkFactory(session_factory, redis_client)


def executor_factory(uow_factory=None):
    if uow_factory is None:
        uow_factory = uow_factory_factory()
    return bootstrap.bootstrap(
        uow_factory=uow_factory,
        password_hasher=PasslibHasher(),
        file_storage=LocalFileStorage(config.LOCAL_FILE_STORAGE_PATH),
        file_crypto=CryptographyFileCrypto(),
        signature_provider=None,
        nonce_manager=None,
        background_worker=NoopBackgroundWorker(),
    )
