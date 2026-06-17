import redis
from sqlalchemy.orm.session import Session
from authgate.service_layer import unit_of_work
from . import repositories


class SqlAlchemyUnitOfWork(unit_of_work.AbstractUnitOfWork):
    def __init__(self, session_factory, redis_client):
        self.session_factory = session_factory
        self.redis_client = redis_client
        self.redis_pipeline = None

    def __enter__(self):
        self.session = self.session_factory()
        self.redis_pipeline = self.redis_client.pipeline(transaction=True)
        self.applications = repositories.SQLAlchemyApplicationRepository(self.session)
        self.bans = repositories.SQLAlchemyBanRepository(self.session)
        self.licenses = repositories.SQLAlchemyLicenseRepository(self.session)
        self.users = repositories.SQLAlchemyUserRepository(self.session)
        self.files = repositories.SQLAlchemyFileRepository(self.session)
        self.admin = repositories.SQLAlchemyAdminRepository(self.session)
        self.user_variables = repositories.SQLAlchemyUserVariableRepository(
            self.session
        )
        self.sessions = repositories.RedisSessionRepository(
            self.redis_pipeline, self.redis_client
        )
        return super().__enter__()

    def __exit__(self, *args):
        super().__exit__(*args)
        self.session.close()

    def _commit(self):
        try:
            self.session.commit()
            self.redis_pipeline.execute()
        except Exception:
            if self.session.is_active:
                self.session.rollback()
            raise

    def rollback(self):
        self.session.rollback()
        if self.redis_pipeline:
            self.redis_pipeline.reset()


class SqlAlchemyUnitOfWorkFactory(unit_of_work.AbstractUnitOfWorkFactory):
    def __init__(self, session_factory, redis_client):
        self.session_factory = session_factory
        self.redis_client = redis_client

    def __call__(self):
        return SqlAlchemyUnitOfWork(self.session_factory, self.redis_client)
