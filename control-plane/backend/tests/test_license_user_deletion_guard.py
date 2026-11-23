from types import SimpleNamespace
from uuid import uuid4

import pytest

from authgate.domain.protection import commands, model
from authgate.service_layer import exceptions, handlers


class FakeUserRepository:
    def __init__(self, users):
        self.users = list(users)
        self.added = []

    def get(self, user_id, application_id):
        return next(
            (
                user
                for user in self.users
                if user.id == user_id and user.application_id == application_id
            ),
            None,
        )

    def get_by_ids(self, user_ids, application_id):
        requested = set(user_ids)
        return [
            user
            for user in self.users
            if user.application_id == application_id and user.id in requested
        ]

    def add(self, user):
        self.added.append(user)


class FakeSessionRepository:
    def __init__(self):
        self.deleted = []

    def get_active_sessions_for_user(self, _user_id):
        return []

    def delete(self, session):
        self.deleted.append(session)


class FakeUnitOfWork:
    def __init__(self, users):
        self.users = FakeUserRepository(users)
        self.sessions = FakeSessionRepository()
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def commit(self):
        self.committed = True


def make_user(application_id, credentials):
    return model.User(
        id=uuid4(),
        application_id=application_id,
        credentials=credentials,
        allowed_number_of_devices=1,
        allowed_number_of_simultaneous_sessions=1,
        registered_devices=[],
        known_ip_addresses=[],
        membership=SimpleNamespace(),
        is_deleted=False,
    )


def test_delete_user_rejects_license_authenticated_identity_before_mutation():
    application_id = uuid4()
    user = make_user(application_id, model.LicenseCodeCredentials("active-key"))
    uow = FakeUnitOfWork([user])

    with pytest.raises(exceptions.LicenseUserDeletionNotAllowed):
        handlers.delete_user(
            commands.DeleteUser(application_id=application_id, user_id=user.id),
            uow,
        )

    assert user.is_deleted is False
    assert user.credentials.license_code == "active-key"
    assert uow.sessions.deleted == []
    assert uow.users.added == []
    assert uow.committed is False


def test_bulk_delete_rejects_mixed_batch_atomically():
    application_id = uuid4()
    password_user = make_user(
        application_id,
        model.UsernamePasswordCredentials("legacy-user", "password-hash"),
    )
    license_user = make_user(
        application_id,
        model.LicenseCodeCredentials("active-key"),
    )
    uow = FakeUnitOfWork([password_user, license_user])

    with pytest.raises(exceptions.LicenseUserDeletionNotAllowed):
        handlers.bulk_delete_users(
            commands.BulkDeleteUsers(
                application_id=application_id,
                user_ids=[password_user.id, license_user.id],
            ),
            uow,
        )

    assert password_user.is_deleted is False
    assert password_user.credentials.username == "legacy-user"
    assert license_user.is_deleted is False
    assert license_user.credentials.license_code == "active-key"
    assert uow.users.added == []
    assert uow.committed is False


def test_delete_user_preserves_legacy_password_user_behavior():
    application_id = uuid4()
    user = make_user(
        application_id,
        model.UsernamePasswordCredentials("legacy-user", "password-hash"),
    )
    uow = FakeUnitOfWork([user])

    handlers.delete_user(
        commands.DeleteUser(application_id=application_id, user_id=user.id),
        uow,
    )

    assert user.is_deleted is True
    assert user.credentials.username.startswith("legacy-user_deleted_")
    assert uow.users.added == [user]
    assert uow.committed is True
