import redis
from sqlalchemy import create_engine
from sqlalchemy.orm.session import sessionmaker
from authgate import config
from authgate.adapters import orm
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWork
from . import run_generate_fake_application

engine = create_engine(config.DATABASE_URI, echo=config.DATABASE_ECHO)
session_factory = sessionmaker(engine, expire_on_commit=False)
redis_client = redis.from_url(config.REDIS_URL)
uow = SqlAlchemyUnitOfWork(session_factory, redis_client)
orm.start_mappers()
run_generate_fake_application(uow=uow)
