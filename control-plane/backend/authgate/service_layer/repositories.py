import abc
import uuid
from typing import Iterable
from authgate.domain import admin, protection


class AbstractRepository[T](abc.ABC):
    def __init__(self):
        self.seen = []

    def get_next_id(self):
        return uuid.uuid4()

    def _append_to_seen(self, obj):
        if obj not in self.seen:
            self.seen.append(obj)

    def _track_and_return(self, result):
        if result is None:
            return result
        if isinstance(result, Iterable) and not isinstance(result, (str, bytes)):
            for item in result:
                self._append_to_seen(item)
            return result
        else:
            self._append_to_seen(result)
            return result

    def add(self, obj):
        self._add(obj)
        self._append_to_seen(obj)

    @abc.abstractmethod
    def _add(self, obj):
        raise NotImplementedError

    @abc.abstractmethod
    def delete(self, obj):
        raise NotImplementedError


class AbstractApplicationRepository(AbstractRepository[protection.model.Application]):
    def get(self, application_id):
        return self._track_and_return(self._get(application_id))

    @abc.abstractmethod
    def _get(self, application_id):
        raise NotImplementedError

    def get_by_api_key(self, api_key):
        return self._track_and_return(self._get_by_api_key(api_key))

    @abc.abstractmethod
    def _get_by_api_key(self, api_key):
        raise NotImplementedError

    def get_by_admin_api_key(self, admin_api_key):
        return self._track_and_return(self._get_by_admin_api_key(admin_api_key))

    @abc.abstractmethod
    def _get_by_admin_api_key(self, admin_api_key):
        raise NotImplementedError

    def get_by_file_api_key(self, file_api_key):
        return self._track_and_return(self._get_by_file_api_key(file_api_key))

    @abc.abstractmethod
    def _get_by_file_api_key(self, file_api_key):
        raise NotImplementedError


class AbstractBanRepository(AbstractRepository[protection.model.Ban]):
    def get(self, id, application_id):
        return self._track_and_return(self._get(id, application_id))

    @abc.abstractmethod
    def _get(self, id, application_id):
        raise NotImplementedError

    def get_by_ids(self, ids, application_id):
        return self._track_and_return(self._get_by_ids(ids, application_id))

    @abc.abstractmethod
    def _get_by_ids(self, ids, application_id):
        raise NotImplementedError

    def get_by_type_and_identifier(self, application_id, type, identifier):
        return self._track_and_return(
            self._get_by_type_and_identifier(application_id, type, identifier)
        )

    @abc.abstractmethod
    def _get_by_type_and_identifier(self, application_id, type, identifier):
        raise NotImplementedError

    def get_ip_address_bans(self, application_id, ip_addresses):
        return self._track_and_return(
            self._get_ip_address_bans(application_id, ip_addresses)
        )

    @abc.abstractmethod
    def _get_ip_address_bans(self, application_id, ip_addresses):
        raise NotImplementedError

    def get_hardware_id_bans(self, application_id, hardware_ids):
        return self._track_and_return(
            self._get_hardware_id_bans(application_id, hardware_ids)
        )

    @abc.abstractmethod
    def _get_hardware_id_bans(self, application_id, hardware_ids):
        raise NotImplementedError

    def get_bans_for_cross_ban(
        self, application_id, ip_address, hardware_id, user_id, license_id
    ):
        return self._track_and_return(
            self._get_bans_for_cross_ban(
                application_id, ip_address, hardware_id, user_id, license_id
            )
        )

    @abc.abstractmethod
    def _get_bans_for_cross_ban(
        self, application_id, ip_address, hardware_id, user_id, license_id
    ):
        raise NotImplementedError


class AbstractLicenseRepository(AbstractRepository[protection.model.License]):
    def get(self, id, application_id):
        return self._track_and_return(self._get(id, application_id))

    @abc.abstractmethod
    def _get(self, id, application_id):
        raise NotImplementedError

    def get_by_code(self, code, application_id):
        return self._track_and_return(self._get_by_code(code, application_id))

    @abc.abstractmethod
    def _get_by_code(self, code, application_id):
        raise NotImplementedError

    def get_by_ids(self, ids, application_id):
        return self._track_and_return(self._get_by_ids(ids, application_id))

    @abc.abstractmethod
    def _get_by_ids(self, ids, application_id):
        raise NotImplementedError


class AbstractUserRepository(AbstractRepository[protection.model.User]):
    def get(self, id, application_id):
        return self._track_and_return(self._get(id, application_id))

    @abc.abstractmethod
    def _get(self, id, application_id):
        raise NotImplementedError

    def get_by_username(self, username, application_id):
        return self._track_and_return(self._get_by_username(username, application_id))

    @abc.abstractmethod
    def _get_by_username(self, username, application_id):
        raise NotImplementedError

    def get_by_ids(self, ids, application_id):
        return self._track_and_return(self._get_by_ids(ids, application_id))

    @abc.abstractmethod
    def _get_by_ids(self, ids, application_id):
        raise NotImplementedError

    def get_by_credentials(self, credentials, application_id):
        return self._track_and_return(
            self._get_by_credentials(credentials, application_id)
        )

    @abc.abstractmethod
    def _get_by_credentials(self, credentials, application_id):
        raise NotImplementedError

    def get_by_license_id(self, license_id, application_id):
        return self._track_and_return(
            self._get_by_license_id(license_id, application_id)
        )

    @abc.abstractmethod
    def _get_by_license_id(self, license_id, application_id):
        raise NotImplementedError


class AbstractFileRepository(AbstractRepository[protection.model.File]):
    def get(self, id, application_id):
        return self._track_and_return(self._get(id, application_id))

    @abc.abstractmethod
    def _get(self, id, application_id):
        raise NotImplementedError

    def get_by_name(self, name, application_id):
        return self._track_and_return(self._get_by_name(name, application_id))

    @abc.abstractmethod
    def _get_by_name(self, name, application_id):
        raise NotImplementedError


class AbstractSessionRepository(AbstractRepository[protection.model.Session]):
    def get(self, session_token):
        return self._track_and_return(self._get(session_token))

    @abc.abstractmethod
    def _get(self, session_token):
        raise NotImplementedError

    def get_active_sessions_for_user(self, user_id):
        return self._track_and_return(self._get_active_sessions_for_user(user_id))

    @abc.abstractmethod
    def _get_active_sessions_for_user(self, user_id):
        raise NotImplementedError

    def touch_presence(self, session_token, seen_at):
        raise NotImplementedError

    def disconnect_presence(self, session_token, disconnected_at):
        raise NotImplementedError


class AbstractAdminRepository(AbstractRepository[admin.model.Admin]):
    def get(self):
        return self._track_and_return(self._get())

    @abc.abstractmethod
    def _get(self):
        raise NotImplementedError


class AbstractUserVariableRepository(AbstractRepository[protection.model.UserVariable]):
    def get(self, id, application_id):
        return self._track_and_return(self._get(id, application_id))

    @abc.abstractmethod
    def _get(self, id, application_id):
        raise NotImplementedError

    def get_by_user_id(self, user_id, application_id):
        return self._track_and_return(self._get_by_user_id(user_id, application_id))

    @abc.abstractmethod
    def _get_by_user_id(self, user_id, application_id):
        raise NotImplementedError

    def get_by_name(self, name, user_id, application_id):
        return self._track_and_return(self._get_by_name(name, user_id, application_id))

    @abc.abstractmethod
    def _get_by_name(self, name, user_id, application_id):
        raise NotImplementedError
