from typing import Callable
import redis
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from authgate import config
from authgate.adapters.background_worker import NoopBackgroundWorker
from authgate.adapters.cache import DictCache
from authgate.adapters.file_crypto import CryptographyFileCrypto
from authgate.adapters.file_storage import LocalFileStorage
from authgate.adapters.nonce_manager import CacheBasedNonceManager
from authgate.adapters.password_hasher import PasslibHasher
from authgate.adapters.signature_provider import HmacSha256SignatureProvider
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.entrypoints import bootstrap
from authgate.service_layer.executor import Executor

__all__ = ["container"]


class Container:
    def __init__(self, executor_factory):
        self.executor_factory = executor_factory


engine = create_engine(config.DATABASE_URI, echo=config.DATABASE_ECHO)
session_factory = sessionmaker(engine, expire_on_commit=False)
redis_client = redis.from_url(config.REDIS_URL)
uow_factory = SqlAlchemyUnitOfWorkFactory(session_factory, redis_client)
password_hasher = PasslibHasher()
file_storage = LocalFileStorage(config.LOCAL_FILE_STORAGE_PATH)
file_crypto = CryptographyFileCrypto()
signature_provider = HmacSha256SignatureProvider()
nonce_manager = CacheBasedNonceManager(DictCache())
container = Container(
    executor_factory=lambda: bootstrap.bootstrap(
        uow_factory=uow_factory,
        password_hasher=password_hasher,
        file_storage=file_storage,
        file_crypto=file_crypto,
        signature_provider=signature_provider,
        nonce_manager=nonce_manager,
        background_worker=NoopBackgroundWorker(),
    )
)
