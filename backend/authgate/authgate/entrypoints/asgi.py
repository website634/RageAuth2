import redis
from rq import Queue
from sqlalchemy import create_engine
from sqlalchemy.orm.session import sessionmaker
from authgate import config
from authgate.adapters.background_tasks.repository import (
    SqlAlchemyTaskRepositoryFactory,
)
from authgate.adapters.background_worker import RQBackgroundWorker
from authgate.adapters.cache import DictCache
from authgate.adapters.file_crypto import CryptographyFileCrypto
from authgate.adapters.file_storage import LocalFileStorage
from authgate.adapters.nonce_manager import CacheBasedNonceManager
from authgate.adapters.password_hasher import PasslibHasher
from authgate.adapters.signature_provider import HmacSha256SignatureProvider
from authgate.adapters.temp_file_handler import StdlibTempFileHandler
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.entrypoints.fastapi.api.ui_admin.dependencies import auth
from . import bootstrap, fastapi

engine = create_engine(config.DATABASE_URI, echo=config.DATABASE_ECHO)
session_factory = sessionmaker(engine, expire_on_commit=False)
redis_client = redis.from_url(config.REDIS_URL)
uow_factory = SqlAlchemyUnitOfWorkFactory(session_factory, redis_client)
password_hasher = PasslibHasher()
file_storage = LocalFileStorage(config.LOCAL_FILE_STORAGE_PATH)
file_crypto = CryptographyFileCrypto()
temp_file_handler = StdlibTempFileHandler()
background_worker = RQBackgroundWorker(
    Queue(connection=redis.from_url(config.EVENT_QUEUE_REDIS_URL))
)
executor = bootstrap.bootstrap(
    uow_factory=uow_factory,
    password_hasher=password_hasher,
    file_storage=file_storage,
    file_crypto=file_crypto,
    signature_provider=HmacSha256SignatureProvider(),
    nonce_manager=CacheBasedNonceManager(DictCache()),
    background_worker=background_worker,
)
task_repository_factory = SqlAlchemyTaskRepositoryFactory(session_factory)
app = fastapi.app_factory(
    executor=executor,
    uow_factory=uow_factory,
    password_hasher=password_hasher,
    task_repository_factory=task_repository_factory,
    temp_file_handler=temp_file_handler,
    file_crypto=file_crypto,
    file_storage=file_storage,
    start_mappers=True,
    root_path=config.API_PREFIX,
    ui_admin_app_auth_dependency=auth.get_current_user,
    enable_response_signing_middleware=True,
)
