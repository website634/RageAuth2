from __future__ import annotations
import abc
from authgate.domain import events
from authgate.service_layer import repositories


class AbstractUnitOfWork(abc.ABC):
    applications: repositories.AbstractApplicationRepository
    bans: repositories.AbstractBanRepository
    licenses: repositories.AbstractLicenseRepository
    users: repositories.AbstractUserRepository
    files: repositories.AbstractFileRepository
    sessions: repositories.AbstractSessionRepository
    admin: repositories.AbstractAdminRepository
    user_variables: repositories.AbstractUserVariableRepository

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

    def collect_new_events(self):
        events_list = []
        repos = [
            self.applications,
            self.bans,
            self.licenses,
            self.users,
            self.files,
            self.sessions,
            self.admin,
            self.user_variables,
        ]
        for repo in repos:
            for obj in repo.seen:
                events_list.extend(obj.events)
                obj.events.clear()
        return events_list


class AbstractUnitOfWorkFactory(abc.ABC):
    @abc.abstractmethod
    def __call__(self):
        raise NotImplementedError
