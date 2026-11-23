import abc
import json
from datetime import datetime
from uuid import UUID
from sqlalchemy import and_, func, select, tuple_
from sqlalchemy.orm import Session, make_transient
from authgate import config
from authgate.adapters import session_storage
from authgate.domain import admin, protection
from authgate.service_layer import repositories


class SQLAlchemyMixin[T]:
    def __init__(self, session):
        super().__init__()
        self.session = session

    def _add(self, obj):
        return self.session.add(obj)

    def delete(self, obj):
        return self.session.delete(obj)


def _exact_or_unique_case_insensitive_match(session, query, column, value):
    normalized_value = value.strip()
    exact_match = (
        session.execute(query.filter(column == normalized_value))
        .scalars()
        .unique()
        .one_or_none()
    )
    if exact_match is not None:
        return exact_match

    case_insensitive_matches = (
        session.execute(
            query.filter(func.lower(column) == normalized_value.lower()).limit(2)
        )
        .scalars()
        .unique()
        .all()
    )
    if len(case_insensitive_matches) == 1:
        return case_insensitive_matches[0]
    return None


class SQLAlchemyApplicationRepository(
    SQLAlchemyMixin[protection.model.Application],
    repositories.AbstractApplicationRepository,
):
    def _get(self, application_id):
        return self.session.get(protection.model.Application, application_id)

    def _get_by_api_key(self, api_key):
        from authgate.adapters.orm import application_table

        obj = (
            self.session.execute(
                select(protection.model.Application).filter(
                    application_table.c.api_key == api_key
                )
            )
            .unique()
            .scalar_one_or_none()
        )
        if obj:
            make_transient(obj)
        return obj

    def _get_by_admin_api_key(self, admin_api_key):
        from authgate.adapters.orm import application_table

        obj = (
            self.session.execute(
                select(protection.model.Application).filter(
                    application_table.c.admin_api_key == admin_api_key
                )
            )
            .unique()
            .scalar_one_or_none()
        )
        if obj:
            make_transient(obj)
        return obj

    def _get_by_file_api_key(self, file_api_key):
        from authgate.adapters.orm import application_table

        obj = (
            self.session.execute(
                select(protection.model.Application).filter(
                    application_table.c.file_api_key == file_api_key
                )
            )
            .unique()
            .scalar_one_or_none()
        )
        if obj:
            make_transient(obj)
        return obj


class SQLAlchemyLicenseRepository(
    SQLAlchemyMixin[protection.model.License], repositories.AbstractLicenseRepository
):
    def _get(self, id, application_id):
        return (
            self.session.execute(
                select(protection.model.License)
                .filter(protection.model.License.application_id == application_id)
                .filter(protection.model.License.id == id)
                .filter(protection.model.License.is_deleted == False)
            )
            .scalars()
            .one_or_none()
        )

    def _get_by_code(self, code, application_id):
        query = select(protection.model.License).filter(
            protection.model.License.application_id == application_id,
            protection.model.License.is_deleted == False,
        )
        return _exact_or_unique_case_insensitive_match(
            self.session,
            query,
            protection.model.License.code,
            code,
        )

    def _get_by_ids(self, ids, application_id):
        return (
            self.session.execute(
                select(protection.model.License)
                .filter(protection.model.License.application_id == application_id)
                .filter(protection.model.License.id.in_(ids))
                .filter(protection.model.License.is_deleted == False)
            )
            .scalars()
            .all()
        )


class SQLAlchemyUserRepository(
    SQLAlchemyMixin[protection.model.User], repositories.AbstractUserRepository
):
    def _get(self, id, application_id):
        user = self.session.get(protection.model.User, (application_id, id))
        if user and user.is_deleted:
            return
        return user

    def _get_by_username(self, username, application_id):
        from authgate.adapters.orm import user_table

        return (
            self.session.execute(
                select(protection.model.User)
                .filter(protection.model.User.application_id == application_id)
                .filter(user_table.c.credentials_type == "username_password")
                .filter(user_table.c.username == username)
                .filter(user_table.c.is_deleted == False)
            )
            .scalars()
            .unique()
            .one_or_none()
        )

    def _get_by_ids(self, ids, application_id):
        return (
            self.session.execute(
                select(protection.model.User)
                .filter(protection.model.User.application_id == application_id)
                .filter(protection.model.User.id.in_(ids))
                .filter(protection.model.User.is_deleted == False)
            )
            .scalars()
            .unique()
            .all()
        )

    def _get_by_credentials(self, credentials, application_id):
        from authgate.adapters.orm import user_table

        query = select(protection.model.User).filter(
            protection.model.User.application_id == application_id,
            user_table.c.is_deleted == False,
        )
        if isinstance(credentials, protection.model.UsernamePasswordCredentials):
            query = query.filter(
                user_table.c.credentials_type == "username_password",
                user_table.c.username == credentials.username,
            )
        elif isinstance(credentials, protection.model.LicenseCodeCredentials):
            query = query.filter(user_table.c.credentials_type == "license_code")
            return _exact_or_unique_case_insensitive_match(
                self.session,
                query,
                user_table.c.license_code,
                credentials.license_code,
            )
        else:
            return
        return self.session.execute(query).scalars().unique().one_or_none()

    def _get_by_license_id(self, license_id, application_id):
        from authgate.adapters.orm import (
            membership_license_adjustment_table,
            membership_table,
            user_table,
        )

        query = (
            select(protection.model.User)
            .join(
                membership_table,
                (protection.model.User.id == membership_table.c.user_id)
                & (
                    protection.model.User.application_id
                    == membership_table.c.application_id
                ),
            )
            .join(
                membership_license_adjustment_table,
                (
                    membership_table.c.id
                    == membership_license_adjustment_table.c.membership_id
                )
                & (
                    membership_table.c.application_id
                    == membership_license_adjustment_table.c.application_id
                ),
            )
            .filter(
                membership_license_adjustment_table.c.license_id == license_id,
                membership_license_adjustment_table.c.revoked_at.is_(None),
                protection.model.User.application_id == application_id,
                user_table.c.is_deleted == False,
            )
        )
        return self.session.execute(query).scalars().unique().one_or_none()


class SQLAlchemyFileRepository(
    SQLAlchemyMixin[protection.model.File], repositories.AbstractFileRepository
):
    def _get(self, id, application_id):
        return self.session.get(protection.model.File, (application_id, id))

    def _get_by_name(self, name, application_id):
        return (
            self.session.execute(
                select(protection.model.File)
                .filter(protection.model.File.application_id == application_id)
                .filter(protection.model.File.name == name)
            )
            .scalars()
            .one_or_none()
        )


class SQLAlchemyBanRepository(
    SQLAlchemyMixin[protection.model.Ban], repositories.AbstractBanRepository
):
    def _get(self, id, application_id):
        ban = self.session.get(protection.model.Ban, (application_id, id))
        if ban and ban.is_deleted:
            return
        return ban

    def _get_by_ids(self, ids, application_id):
        return (
            self.session.execute(
                select(protection.model.Ban)
                .filter(protection.model.Ban.application_id == application_id)
                .filter(protection.model.Ban.id.in_(ids))
                .filter(protection.model.Ban.is_deleted == False)
            )
            .scalars()
            .unique()
            .all()
        )

    def _get_by_type_and_identifier(self, application_id, type, identifier):
        return (
            self.session.execute(
                select(protection.model.Ban)
                .filter(protection.model.Ban.application_id == application_id)
                .filter(protection.model.Ban.type == type.value)
                .filter(protection.model.Ban.identifier == identifier)
                .filter(protection.model.Ban.is_deleted == False)
            )
            .scalars()
            .unique()
            .one_or_none()
        )

    def _get_ip_address_bans(self, application_id, ip_addresses):
        if not ip_addresses:
            return []
        return (
            self.session.execute(
                select(protection.model.Ban)
                .filter(protection.model.Ban.application_id == application_id)
                .filter(
                    protection.model.Ban.type
                    == protection.model.BanType.IP_ADDRESS.value
                )
                .filter(protection.model.Ban.identifier.in_(ip_addresses))
                .filter(protection.model.Ban.is_deleted == False)
            )
            .scalars()
            .unique()
            .all()
        )

    def _get_hardware_id_bans(self, application_id, hardware_ids):
        if not hardware_ids:
            return []
        return (
            self.session.execute(
                select(protection.model.Ban)
                .filter(protection.model.Ban.application_id == application_id)
                .filter(
                    protection.model.Ban.type
                    == protection.model.BanType.HARDWARE_ID.value
                )
                .filter(protection.model.Ban.identifier.in_(hardware_ids))
                .filter(protection.model.Ban.is_deleted == False)
            )
            .scalars()
            .unique()
            .all()
        )

    def _get_bans_for_cross_ban(
        self, application_id, ip_address, hardware_id, user_id, license_id
    ):
        pairs = []
        if ip_address:
            pairs.append((protection.model.BanType.IP_ADDRESS.value, ip_address))
        if hardware_id:
            pairs.append((protection.model.BanType.HARDWARE_ID.value, hardware_id))
        if user_id:
            pairs.append((protection.model.BanType.USER.value, str(user_id)))
        if license_id:
            pairs.append((protection.model.BanType.LICENSE.value, str(license_id)))
        if not pairs:
            return []
        stmt = select(protection.model.Ban).where(
            and_(
                protection.model.Ban.application_id == application_id,
                tuple_(protection.model.Ban.type, protection.model.Ban.identifier).in_(
                    pairs
                ),
                protection.model.Ban.is_deleted == False,
            )
        )
        results = self.session.execute(stmt).scalars().unique().all()
        return results


class AbstractRedisRepository[T](repositories.AbstractRepository[T]):
    def __init__(self, redis_pipeline, redis_client, key_prefix):
        super().__init__()
        self.redis_pipeline = redis_pipeline
        self.redis_client = redis_client
        self.key_prefix = key_prefix

    @abc.abstractmethod
    def _serialize(self, obj): ...
    @abc.abstractmethod
    def _deserialize(self, data): ...
    @abc.abstractmethod
    def _get_key_for_object(self, obj): ...
    def _add(self, obj):
        key = f"{self.key_prefix}{self._get_key_for_object(obj)}"
        data, ttl_seconds = self._serialize(obj)
        if ttl_seconds > 0:
            self.redis_pipeline.setex(key, ttl_seconds, data)
            self._after_add(obj, ttl_seconds)

    def delete(self, obj):
        key = f"{self.key_prefix}{self._get_key_for_object(obj)}"
        self.redis_pipeline.delete(key)
        self._after_delete(obj)

    def _after_add(self, obj, ttl_seconds):
        pass

    def _after_delete(self, obj):
        pass


class RedisSessionRepository(
    AbstractRedisRepository[protection.model.Session],
    repositories.AbstractSessionRepository,
):
    def __init__(self, redis_pipeline, redis_client):
        super().__init__(redis_pipeline, redis_client, "session:")
        self.user_sessions_prefix = "user_sessions:"

    def _get_key_for_object(self, obj):
        return session_storage.storage_id(obj.session_token)

    def _after_add(self, obj, ttl_seconds):
        user_sessions_key = f"{self.user_sessions_prefix}{obj.user_id}"
        self.redis_pipeline.sadd(user_sessions_key, self._get_key_for_object(obj))
        self.redis_pipeline.expire(user_sessions_key, ttl_seconds + 60)

    def _after_delete(self, obj):
        user_sessions_key = f"{self.user_sessions_prefix}{obj.user_id}"
        self.redis_pipeline.srem(user_sessions_key, self._existing_identity(obj))

    def delete(self, obj):
        self.redis_pipeline.delete(f"{self.key_prefix}{self._existing_identity(obj)}")
        self._after_delete(obj)

    def _existing_identity(self, obj):
        return getattr(obj, "_redis_storage_id", self._get_key_for_object(obj))

    def _serialize(self, obj):
        session_data = {
            **session_storage.token_fields(obj.session_token),
            "application_id": str(obj.application_id),
            "user_id": str(obj.user_id),
            "issued_at": obj.issued_at.isoformat(),
            "expires_at": obj.expires_at.isoformat(),
            "absolute_expires_at": obj.absolute_expires_at.isoformat(),
            "ip_address": obj.ip_address,
            "user_agent": obj.user_agent,
            "auth_method": obj.auth_method.value,
            "device_id": str(obj.device_id) if obj.device_id else None,
            "last_seen_at": obj.last_seen_at.isoformat(),
            "disconnected_at": (
                obj.disconnected_at.isoformat() if obj.disconnected_at else None
            ),
        }
        ttl_seconds = int(
            (obj.expires_at - datetime.now(obj.expires_at.tzinfo)).total_seconds()
        )
        return json.dumps(session_data), ttl_seconds

    def _deserialize(self, data, identity):
        data = json.loads(data)
        session = protection.model.Session(
            session_token=session_storage.read_token(data, identity),
            application_id=UUID(data["application_id"]),
            user_id=UUID(data["user_id"]),
            issued_at=datetime.fromisoformat(data["issued_at"]),
            expires_at=datetime.fromisoformat(data["expires_at"]),
            absolute_expires_at=(
                datetime.fromisoformat(data["absolute_expires_at"])
                if data.get("absolute_expires_at")
                else None
            ),
            ip_address=data["ip_address"],
            user_agent=data["user_agent"],
            auth_method=protection.model.AuthMethod(data["auth_method"]),
            device_id=UUID(data["device_id"]) if data.get("device_id") else None,
            last_seen_at=datetime.fromisoformat(
                data.get("last_seen_at") or data["issued_at"]
            ),
            disconnected_at=(
                datetime.fromisoformat(data["disconnected_at"])
                if data.get("disconnected_at")
                else None
            ),
        )
        session._redis_storage_id = identity
        return session

    def _mutate_presence(self, script, session_token, timestamp):
        if session_token.startswith("h1:"):
            return False
        identity = session_storage.storage_id(session_token)
        result = int(self.redis_client.eval(
            script, 1, f"{self.key_prefix}{identity}", timestamp.isoformat()
        ))
        if result == 0 and config.CORE_REDIS_ALLOW_LEGACY_SESSION_READ and identity != session_token:
            result = int(self.redis_client.eval(
                script, 1, f"{self.key_prefix}{session_token}", timestamp.isoformat()
            ))
        return result == 1

    def touch_presence(self, session_token, seen_at):
        script = """
        local key = KEYS[1]
        local raw = redis.call('GET', key)
        if not raw then return 0 end
        local ttl = redis.call('PTTL', key)
        if ttl <= 0 then return 0 end
        local data = cjson.decode(raw)
        if data.disconnected_at ~= nil and data.disconnected_at ~= cjson.null then
            return -1
        end
        data.last_seen_at = ARGV[1]
        redis.call('SET', key, cjson.encode(data), 'PX', ttl)
        return 1
        """
        return self._mutate_presence(script, session_token, seen_at)

    def disconnect_presence(self, session_token, disconnected_at):
        script = """
        local key = KEYS[1]
        local raw = redis.call('GET', key)
        if not raw then return 0 end
        local ttl = redis.call('PTTL', key)
        if ttl <= 0 then return 0 end
        local data = cjson.decode(raw)
        data.last_seen_at = ARGV[1]
        data.disconnected_at = ARGV[1]
        redis.call('SET', key, cjson.encode(data), 'PX', ttl)
        return 1
        """
        return self._mutate_presence(script, session_token, disconnected_at)

    def _get(self, session_token):
        if session_token.startswith("h1:"):
            return
        identity = session_storage.storage_id(session_token)
        key = f"{self.key_prefix}{identity}"
        data = self.redis_client.get(key)
        if not data and config.CORE_REDIS_ALLOW_LEGACY_SESSION_READ and identity != session_token:
            identity = session_token
            data = self.redis_client.get(f"{self.key_prefix}{identity}")
        if not data:
            return
        session = self._deserialize(data.decode(), identity)
        if session.session_token == session_token:
            return session

    def _get_active_sessions_for_user(self, user_id):
        user_sessions_key = f"{self.user_sessions_prefix}{user_id}"
        session_tokens = self.redis_client.smembers(user_sessions_key)
        if not session_tokens:
            return []
        sessions = []
        pipe = self.redis_client.pipeline()
        identities = [token.decode() for token in session_tokens]
        for identity in identities:
            pipe.get(f"{self.key_prefix}{identity}")
        results = pipe.execute()
        for identity, data in zip(identities, results, strict=True):
            if data:
                session = self._deserialize(data.decode(), identity)
                sessions.append(session)
        return sessions


class SQLAlchemyAdminRepository(
    SQLAlchemyMixin[admin.model.Admin], repositories.AbstractAdminRepository
):
    def _get(self):
        return self.session.execute(select(admin.model.Admin)).scalar_one_or_none()


class SQLAlchemyUserVariableRepository(
    SQLAlchemyMixin[protection.model.UserVariable],
    repositories.AbstractUserVariableRepository,
):
    def _get(self, id, application_id):
        return self.session.get(protection.model.UserVariable, (application_id, id))

    def _get_by_user_id(self, user_id, application_id):
        return (
            self.session.execute(
                select(protection.model.UserVariable)
                .filter(protection.model.UserVariable.application_id == application_id)
                .filter(protection.model.UserVariable.user_id == user_id)
                .order_by(protection.model.UserVariable.name.asc())
            )
            .scalars()
            .all()
        )

    def _get_by_name(self, name, user_id, application_id):
        return (
            self.session.execute(
                select(protection.model.UserVariable)
                .filter(protection.model.UserVariable.application_id == application_id)
                .filter(protection.model.UserVariable.user_id == user_id)
                .filter(protection.model.UserVariable.name == name)
            )
            .scalars()
            .one_or_none()
        )
