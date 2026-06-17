from __future__ import annotations
import abc
import uuid
from typing import Callable
from uuid import UUID
from sqlalchemy.orm import Session
from . import model


class AbstractTaskRepository(abc.ABC):
    def get_next_id(self):
        return uuid.uuid4()

    @abc.abstractmethod
    def add(self, obj):
        raise NotImplementedError

    @abc.abstractmethod
    def delete(self, obj):
        raise NotImplementedError

    @abc.abstractmethod
    def get(self, id):
        raise NotImplementedError

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.rollback()

    def commit(self):
        self._commit()

    @abc.abstractmethod
    def _commit(self):
        raise NotImplementedError

    @abc.abstractmethod
    def rollback(self):
        raise NotImplementedError


class SQLAlchemyTaskRepository(AbstractTaskRepository):
    def __init__(self, session_factory):
        super().__init__()
        self.session_factory = session_factory

    def __enter__(self):
        self.session = self.session_factory()
        return super().__enter__()

    def __exit__(self, *args):
        super().__exit__(*args)
        self.session.close()

    def _commit(self):
        self.session.commit()

    def rollback(self):
        self.session.rollback()

    def add(self, obj):
        return self.session.add(obj)

    def delete(self, obj):
        return self.session.delete(obj)

    def get(self, id):
        return self.session.get(model.Task, id)


class AbstractTaskRepositoryFactory(abc.ABC):
    @abc.abstractmethod
    def __call__(self):
        raise NotImplementedError


class SqlAlchemyTaskRepositoryFactory(AbstractTaskRepositoryFactory):
    def __init__(self, session_factory):
        self.session_factory = session_factory

    def __call__(self):
        return SQLAlchemyTaskRepository(self.session_factory)
