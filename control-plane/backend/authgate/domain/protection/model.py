from __future__ import annotations
import abc
import enum
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4
from . import _utils, exceptions, interfaces

REQUEST_SIGNING_WINDOW_SECONDS = 10
SESSION_ABSOLUTE_LIFETIME = timedelta(hours=24)
GPU_FINGERPRINT_DIGEST_LENGTH = 64
logger = logging.getLogger(__name__)


def _is_gpu_fingerprint(value, prefix):
    if not isinstance(value, str) or not value.startswith(prefix):
        return False
    digest = value[len(prefix) :]
    return len(digest) == GPU_FINGERPRINT_DIGEST_LENGTH and all(
        character in "0123456789abcdef" for character in digest
    )


@dataclass
class ApplicationKeys:
    api_key: str
    api_secret: str
    files_encryption_key: bytes
    request_signing_key: bytes
    response_signing_key: bytes
    admin_api_key: str
    file_api_key: str
    file_api_signing_key: bytes


def regenerate_api_secret(application):
    application.keys = ApplicationKeys(
        api_key=application.keys.api_key,
        api_secret=_utils.generate_api_secret(),
        files_encryption_key=application.keys.files_encryption_key,
        request_signing_key=application.keys.request_signing_key,
        response_signing_key=application.keys.response_signing_key,
        admin_api_key=application.keys.admin_api_key,
        file_api_key=application.keys.file_api_key,
        file_api_signing_key=application.keys.file_api_signing_key,
    )


def regenerate_files_encryption_key(application):
    application.keys = ApplicationKeys(
        api_key=application.keys.api_key,
        api_secret=application.keys.api_secret,
        files_encryption_key=_utils.generate_key(),
        request_signing_key=application.keys.request_signing_key,
        response_signing_key=application.keys.response_signing_key,
        admin_api_key=application.keys.admin_api_key,
        file_api_key=application.keys.file_api_key,
        file_api_signing_key=application.keys.file_api_signing_key,
    )


def regenerate_request_signing_key(application):
    application.keys = ApplicationKeys(
        api_key=application.keys.api_key,
        api_secret=application.keys.api_secret,
        files_encryption_key=application.keys.files_encryption_key,
        request_signing_key=_utils.generate_key(),
        response_signing_key=application.keys.response_signing_key,
        admin_api_key=application.keys.admin_api_key,
        file_api_key=application.keys.file_api_key,
        file_api_signing_key=application.keys.file_api_signing_key,
    )


def regenerate_response_signing_key(application):
    application.keys = ApplicationKeys(
        api_key=application.keys.api_key,
        api_secret=application.keys.api_secret,
        files_encryption_key=application.keys.files_encryption_key,
        request_signing_key=application.keys.request_signing_key,
        response_signing_key=_utils.generate_key(),
        admin_api_key=application.keys.admin_api_key,
        file_api_key=application.keys.file_api_key,
        file_api_signing_key=application.keys.file_api_signing_key,
    )


def regenerate_admin_api_key(application):
    application.keys = ApplicationKeys(
        api_key=application.keys.api_key,
        api_secret=application.keys.api_secret,
        files_encryption_key=application.keys.files_encryption_key,
        request_signing_key=application.keys.request_signing_key,
        response_signing_key=application.keys.response_signing_key,
        admin_api_key=_utils.generate_admin_api_key(),
        file_api_key=application.keys.file_api_key,
        file_api_signing_key=application.keys.file_api_signing_key,
    )


def regenerate_file_api_credentials(application):
    application.keys = ApplicationKeys(
        api_key=application.keys.api_key,
        api_secret=application.keys.api_secret,
        files_encryption_key=application.keys.files_encryption_key,
        request_signing_key=application.keys.request_signing_key,
        response_signing_key=application.keys.response_signing_key,
        admin_api_key=application.keys.admin_api_key,
        file_api_key=_utils.generate_file_api_key(),
        file_api_signing_key=_utils.generate_key(),
    )


class Application:
    def __init__(
        self,
        id,
        name,
        variables,
        keys,
        settings,
        license_gate_frozen_at=None,
        license_gate_updated_at=None,
        license_gate_revision=None,
    ):
        self.id = id
        self.name = name
        self.variables = variables
        self.keys = keys
        self.settings = settings
        self.license_gate_frozen_at = license_gate_frozen_at
        self.license_gate_updated_at = license_gate_updated_at
        self.license_gate_revision = license_gate_revision
        self.events = []

    @property
    def is_license_gate_frozen(self):
        return self.license_gate_frozen_at is not None

    def add_variable(self, name, value, is_public):
        if len(self.variables) >= 50:
            raise exceptions.VariableLimitReached()
        if name in [v.name for v in self.variables]:
            raise exceptions.VariableNameTaken()
        obj = Variable(self.id, name, value, is_public)
        self.variables.append(obj)
        return obj

    def edit_variable(self, current_name, name, value, is_public):
        var = None
        for v in self.variables:
            if v.name == current_name:
                var = v
            if v.name == name and v != var:
                raise exceptions.VariableNameTaken()
        if not var:
            raise exceptions.VariableNotFound()
        idx = self.variables.index(var)
        self.variables[idx].name = name
        self.variables[idx].value = value
        self.variables[idx].is_public = is_public
        return self.variables[idx]

    def delete_variable(self, name):
        var = next(filter(lambda v: v.name == name, self.variables), None)
        if not var:
            raise exceptions.VariableNotFound()
        idx = self.variables.index(var)
        del self.variables[idx]


class BanStatus(str, enum.Enum):
    BANNED = "banned"
    UNBANNED = "unbanned"


class BanType(str, enum.Enum):
    USER = "user"
    IP_ADDRESS = "ip_address"
    HARDWARE_ID = "hardware_id"
    LICENSE = "license"


class DecidedBy(str, enum.Enum):
    ADMIN = "admin"
    SYSTEM = "system"


class BanDecision:
    def __init__(
        self, sequence, ban_id, application_id, status, reason, decided_by, decided_at
    ):
        self.sequence = sequence
        self.ban_id = ban_id
        self.application_id = application_id
        self.status = status
        self.reason = reason
        self.decided_by = decided_by
        self.decided_at = decided_at


class Ban:
    def __init__(self, id, application_id, type, identifier, decisions, is_deleted):
        self.id = id
        self.application_id = application_id
        self.type = type
        self.identifier = identifier
        self.decisions = decisions
        self.is_deleted = is_deleted
        self.events = []

    def _get_next_sequence(self):
        if not self.decisions:
            return 1
        return max(e.sequence for e in self.decisions) + 1

    @property
    def status(self):
        if not self.decisions:
            return BanStatus.BANNED
        latest = max(self.decisions, key=lambda e: e.sequence)
        return latest.status

    @property
    def is_active(self):
        return self.status == BanStatus.BANNED

    def report(self, reason, decided_by):
        self.decisions.append(
            BanDecision(
                sequence=self._get_next_sequence(),
                ban_id=self.id,
                application_id=self.application_id,
                status=BanStatus.BANNED,
                reason=reason,
                decided_by=decided_by,
                decided_at=datetime.now(UTC),
            )
        )

    def unban(self, reason, decided_by):
        self.decisions.append(
            BanDecision(
                sequence=self._get_next_sequence(),
                ban_id=self.id,
                application_id=self.application_id,
                status=BanStatus.UNBANNED,
                reason=reason,
                decided_by=decided_by,
                decided_at=datetime.now(UTC),
            )
        )


@dataclass
class ApplicationSettings:
    allow_anonymous_access: bool
    enable_token_auth: bool
    enable_request_signing: bool
    enable_response_signing: bool
    enable_legacy_auth: bool
    use_device_authentication: bool


@dataclass()
class Variable:
    application_id: UUID
    name: str
    value: str
    is_public: bool


class ProcessingStatus(str, enum.Enum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class StorageStatus(str, enum.Enum):
    NOT_STORED = "NOT_STORED"
    STORED_PLAIN = "STORED_PLAIN"
    STORED_ENCRYPTED = "STORED_ENCRYPTED"


class FileSource(str, enum.Enum):
    DASHBOARD = "DASHBOARD"
    ADMIN_API = "ADMIN_API"


class File:
    def __init__(
        self,
        id,
        application_id,
        name,
        is_public,
        processing_status,
        mime_type,
        original_filename,
        store_encrypted,
        size_bytes,
        storage_path,
        storage_status,
        source,
    ):
        self.id = id
        self.application_id = application_id
        self.name = name
        self.is_public = is_public
        self.processing_status = processing_status
        self.mime_type = mime_type
        self.original_filename = original_filename
        self.store_encrypted = store_encrypted
        self.size_bytes = size_bytes
        self.storage_path = storage_path
        self.storage_status = storage_status
        self.source = source
        self.events = []

    def mark_pending(self):
        self.processing_status = ProcessingStatus.PENDING

    def mark_processing(self):
        self.processing_status = ProcessingStatus.PROCESSING

    def mark_completed(self):
        self.processing_status = ProcessingStatus.COMPLETED

    def mark_failed(self):
        self.processing_status = ProcessingStatus.FAILED

    def mark_stored_plain(self, storage_path, size_bytes):
        self.storage_path = storage_path
        self.size_bytes = size_bytes
        self.storage_status = StorageStatus.STORED_PLAIN
        self.mark_completed()

    def mark_stored_encrypted(self, size_bytes):
        self.size_bytes = size_bytes
        self.storage_status = StorageStatus.STORED_ENCRYPTED
        self.mark_completed()


class Credentials(abc.ABC):
    def __init__(self, type):
        self.type = type

    @abc.abstractmethod
    def anonymized(self):
        pass


class UsernamePasswordCredentials(Credentials):
    def __init__(self, username, password):
        super().__init__("username_password")
        self.username = username
        self.password = password

    def anonymized(self):
        return UsernamePasswordCredentials(
            username=f"{self.username}_deleted_{uuid4().hex[:8]}",
            password=self.password,
        )


class LicenseCodeCredentials(Credentials):
    def __init__(self, license_code):
        super().__init__("license_code")
        self.license_code = license_code

    def anonymized(self):
        return LicenseCodeCredentials(
            license_code=f"{self.license_code}_deleted_{uuid4().hex[:8]}"
        )


class Device:
    def __init__(
        self,
        id,
        user_id,
        application_id,
        hardware_id,
        gpu_hardware_id,
        registered_at,
        hardware_id_reset_at=None,
    ):
        self.id = id
        self.hardware_id = hardware_id
        self.gpu_hardware_id = gpu_hardware_id
        self.user_id = user_id
        self.application_id = application_id
        self.registered_at = registered_at
        self.hardware_id_reset_at = hardware_id_reset_at

    @property
    def is_hardware_id_reset_pending(self):
        return self.hardware_id_reset_at is not None

    def record_gpu_hardware_id(
        self, gpu_hardware_id, allow_legacy_fingerprint_variance=False
    ):
        if self.gpu_hardware_id is None:
            if gpu_hardware_id:
                self.gpu_hardware_id = gpu_hardware_id
            return

        if gpu_hardware_id and hmac.compare_digest(
            self.gpu_hardware_id, gpu_hardware_id
        ):
            return

        # SDK v1 hashes volatile display-adapter enumeration data. This exception
        # is reachable only after the existing machine HWID matched exactly.
        if (
            allow_legacy_fingerprint_variance
            and _is_gpu_fingerprint(self.gpu_hardware_id, "gpu_")
            and _is_gpu_fingerprint(gpu_hardware_id, "gpu_")
        ):
            logger.warning(
                "Accepted legacy GPU fingerprint variance for device %s, user %s, application %s after exact machine-HWID match",
                self.id,
                self.user_id,
                self.application_id,
            )
            return

        raise exceptions.GpuHardwareIdMismatch()

    def mark_hardware_id_reset_pending(self, occurred_at=None):
        if self.is_hardware_id_reset_pending:
            return False
        self.hardware_id_reset_at = occurred_at or datetime.now(UTC)
        return True

    def rebind_hardware_id(self, hardware_id, gpu_hardware_id):
        if not self.is_hardware_id_reset_pending:
            raise exceptions.DeviceNotRegistered()
        self.record_gpu_hardware_id(gpu_hardware_id)
        self.hardware_id = hardware_id
        self.hardware_id_reset_at = None


class KnownIpAddress:
    def __init__(self, id, user_id, application_id, ip_address, last_seen_at):
        self.id = id
        self.user_id = user_id
        self.application_id = application_id
        self.ip_address = ip_address
        self.last_seen_at = last_seen_at

    def update_last_seen_at(self, last_seen_at):
        self.last_seen_at = last_seen_at


class User:
    def __init__(
        self,
        id,
        application_id,
        credentials,
        allowed_number_of_devices,
        allowed_number_of_simultaneous_sessions,
        registered_devices,
        known_ip_addresses,
        membership,
        is_deleted,
    ):
        self.id = id
        self.application_id = application_id
        self.credentials = credentials
        self.allowed_number_of_devices = allowed_number_of_devices
        self.allowed_number_of_simultaneous_sessions = (
            allowed_number_of_simultaneous_sessions
        )
        self.registered_devices = registered_devices
        self.known_ip_addresses = known_ip_addresses
        self.membership = membership
        self.is_deleted = is_deleted
        self.events = []

    def register_device(self, hardware_id, gpu_hardware_id=None):
        if len(self.registered_devices) >= self.allowed_number_of_devices:
            raise exceptions.MaximumNumberOfDevicesReached()
        if any(d.hardware_id == hardware_id for d in self.registered_devices):
            raise exceptions.DeviceAlreadyRegistered()
        device = Device(
            uuid4(),
            self.id,
            self.application_id,
            hardware_id,
            gpu_hardware_id,
            datetime.now(UTC),
        )
        self.registered_devices.append(device)
        return device

    def get_registered_device_by_hardware_id(self, hardware_id):
        return next(
            filter(
                lambda d: not d.is_hardware_id_reset_pending
                and d.hardware_id == hardware_id,
                self.registered_devices,
            ),
            None,
        )

    def rebind_pending_device(self, hardware_id, gpu_hardware_id):
        pending_devices = [
            device
            for device in self.registered_devices
            if device.is_hardware_id_reset_pending
        ]
        if not pending_devices:
            return None

        if gpu_hardware_id:
            matching_devices = [
                device
                for device in pending_devices
                if device.gpu_hardware_id is not None
                and hmac.compare_digest(device.gpu_hardware_id, gpu_hardware_id)
            ]
        else:
            matching_devices = []

        if not matching_devices:
            unbound_devices = [
                device for device in pending_devices if device.gpu_hardware_id is None
            ]
            if len(unbound_devices) == 1:
                matching_devices = unbound_devices

        if len(matching_devices) != 1:
            raise exceptions.GpuHardwareIdMismatch()

        device = matching_devices[0]
        device.rebind_hardware_id(hardware_id, gpu_hardware_id)
        return device

    def unregister_device(self, device_id, session_repository):
        device = next(
            filter(lambda d: d.id == device_id, self.registered_devices), None
        )
        if not device:
            raise exceptions.DeviceNotRegistered()
        active_sessions = session_repository.get_active_sessions_for_user(self.id)
        sessions_to_delete = [s for s in active_sessions if s.device_id == device_id]
        for session in sessions_to_delete:
            session_repository.delete(session)
        self.registered_devices.remove(device)

    def anonymize_credentials(self):
        self.credentials = self.credentials.anonymized()

    def record_ip_address(self, ip_address):
        now = datetime.now(UTC)
        existing_ip = next(
            (kip for kip in self.known_ip_addresses if kip.ip_address == ip_address),
            None,
        )
        if existing_ip:
            existing_ip.update_last_seen_at(now)
        else:
            new_known_ip = KnownIpAddress(
                uuid4(), self.application_id, self.id, ip_address, now
            )
            self.known_ip_addresses.append(new_known_ip)


class Membership:
    def __init__(
        self,
        id,
        user_id,
        application_id,
        adjustments,
        active_until,
        is_lifetime,
        frozen_at=None,
        frozen_by_license_id=None,
        session_invalid_before=None,
    ):
        self.id = id
        self.user_id = user_id
        self.application_id = application_id
        self.adjustments = adjustments
        self.active_until = active_until
        self.is_lifetime = is_lifetime
        self.frozen_at = frozen_at
        self.frozen_by_license_id = frozen_by_license_id
        self.session_invalid_before = session_invalid_before

    @property
    def is_frozen(self):
        return self.frozen_at is not None

    def _is_time_active_at(self, reference_time):
        if self.is_lifetime:
            return True
        if self.active_until is None:
            return False
        return self.active_until >= reference_time

    @property
    def is_active(self):
        if self.is_frozen:
            return False
        return self._is_time_active_at(datetime.now(UTC))

    def remaining_seconds(self, reference_time=None):
        if self.is_lifetime:
            return None
        if self.active_until is None:
            return 0
        effective_reference_time = self.frozen_at or reference_time or datetime.now(UTC)
        return max(
            0,
            int((self.active_until - effective_reference_time).total_seconds()),
        )

    def freeze(self, license_id, occurred_at=None):
        if self.is_frozen:
            if self.frozen_by_license_id == license_id:
                raise exceptions.MembershipAlreadyFrozen()
            raise exceptions.MembershipFrozenByAnotherLicense()
        frozen_at = occurred_at or datetime.now(UTC)
        if not self._is_time_active_at(frozen_at):
            raise exceptions.InactiveMembership()
        self.frozen_at = frozen_at
        self.frozen_by_license_id = license_id
        if (
            self.session_invalid_before is None
            or frozen_at > self.session_invalid_before
        ):
            self.session_invalid_before = frozen_at

    def invalidates_session_issued_at(self, issued_at):
        return (
            self.session_invalid_before is not None
            and issued_at <= self.session_invalid_before
        )

    def invalidate_sessions(self, occurred_at=None):
        invalid_before = occurred_at or datetime.now(UTC)
        if (
            self.session_invalid_before is None
            or invalid_before > self.session_invalid_before
        ):
            self.session_invalid_before = invalid_before

    def unfreeze(self, license_id, occurred_at=None):
        if not self.is_frozen:
            raise exceptions.MembershipNotFrozen()
        if self.frozen_by_license_id != license_id:
            raise exceptions.MembershipFrozenByAnotherLicense()
        unfrozen_at = occurred_at or datetime.now(UTC)
        if unfrozen_at < self.frozen_at:
            raise ValueError("Unfreeze time cannot be before freeze time")
        if not self.is_lifetime and self.active_until is not None:
            self.active_until += unfrozen_at - self.frozen_at
        if (
            self.session_invalid_before is None
            or unfrozen_at > self.session_invalid_before
        ):
            self.session_invalid_before = unfrozen_at
        self.frozen_at = None
        self.frozen_by_license_id = None

    def adjust(self, adjustment, effective_reference_time=None):
        if self.is_lifetime and not adjustment.revokes_lifetime_access:
            raise exceptions.NoUpgradePossible()
        self.adjustments.append(adjustment)
        if adjustment.grants_lifetime_access:
            self.is_lifetime = True
            self.active_until = None
        elif adjustment.revokes_lifetime_access:
            self.is_lifetime = False
        if adjustment.minutes is not None:
            reference_time = (
                self.frozen_at or effective_reference_time or adjustment.occurred_at
            )
            if self._is_time_active_at(reference_time):
                base_time = self.active_until
            else:
                base_time = reference_time
            duration_delta = timedelta(minutes=adjustment.minutes)
            new_active_until = base_time + duration_delta
            if new_active_until < reference_time:
                new_active_until = reference_time
            self.active_until = new_active_until


class MembershipAdjustment(abc.ABC):
    def __init__(
        self,
        id,
        membership_id,
        application_id,
        type,
        occurred_at,
        minutes,
        grants_lifetime_access,
        revokes_lifetime_access,
    ):
        if grants_lifetime_access and revokes_lifetime_access:
            raise ValueError(
                "An adjustment cannot both grant and revoke lifetime access."
            )
        self.id = id
        self.membership_id = membership_id
        self.application_id = application_id
        self.type = type
        self.occurred_at = occurred_at
        self.minutes = minutes
        self.grants_lifetime_access = grants_lifetime_access
        self.revokes_lifetime_access = revokes_lifetime_access


class MembershipLicenseAdjustment(MembershipAdjustment):
    def __init__(self, id, application_id, membership_id, license, occurred_at):
        grants_lifetime = license.limited_to_minutes is None
        super().__init__(
            id,
            membership_id,
            application_id,
            "license",
            occurred_at,
            minutes=license.limited_to_minutes,
            grants_lifetime_access=grants_lifetime,
            revokes_lifetime_access=False,
        )
        self.license = license


class MembershipAdminBulkAdjustment(MembershipAdjustment):
    def __init__(
        self,
        id,
        application_id,
        membership_id,
        adjustment_delta_minutes,
        set_lifetime,
        remove_lifetime,
        occurred_at,
        reason,
    ):
        super().__init__(
            id,
            membership_id,
            application_id,
            "bulk",
            occurred_at,
            minutes=adjustment_delta_minutes,
            grants_lifetime_access=set_lifetime,
            revokes_lifetime_access=remove_lifetime,
        )
        self.adjustment_delta_minutes = adjustment_delta_minutes
        self.set_lifetime = set_lifetime
        self.remove_lifetime = remove_lifetime
        self.reason = reason


class MembershipAdminApiAdjustment(MembershipAdjustment):
    def __init__(
        self, id, application_id, membership_id, adjustment_delta_minutes, occurred_at
    ):
        super().__init__(
            id,
            membership_id,
            application_id,
            "admin_api",
            occurred_at,
            minutes=adjustment_delta_minutes,
            grants_lifetime_access=False,
            revokes_lifetime_access=False,
        )
        self.adjustment_delta_minutes = adjustment_delta_minutes


class LicenseDeletedMembershipAdjustment(MembershipAdjustment):
    def __init__(
        self,
        id,
        application_id,
        membership_id,
        license_id,
        license_limited_to_minutes,
        occurred_at,
    ):
        revokes_lifetime = license_limited_to_minutes is None
        minutes_to_remove = (
            -license_limited_to_minutes
            if license_limited_to_minutes is not None
            else None
        )
        super().__init__(
            id,
            membership_id,
            application_id,
            "license_deleted",
            occurred_at,
            minutes=minutes_to_remove,
            grants_lifetime_access=False,
            revokes_lifetime_access=revokes_lifetime,
        )
        self.license_id = license_id
        self.license_limited_to_minutes = license_limited_to_minutes


class UserVariable:
    def __init__(self, id, application_id, user_id, name, value):
        self.id = id
        self.application_id = application_id
        self.user_id = user_id
        self.name = name
        self.value = value
        self.events = []


class License:
    def __init__(
        self,
        id,
        application_id,
        code,
        is_credentials_license,
        limited_to_minutes,
        activated,
        is_deleted,
        frozen_at=None,
    ):
        self.id = id
        self.application_id = application_id
        self.code = code
        self.is_credentials_license = is_credentials_license
        self.limited_to_minutes = limited_to_minutes
        self.activated = activated
        self.is_deleted = is_deleted
        self.frozen_at = frozen_at
        self.events = []

    @property
    def is_frozen(self):
        return self.frozen_at is not None

    def freeze(self, occurred_at=None):
        if self.is_frozen:
            raise exceptions.MembershipAlreadyFrozen()
        self.frozen_at = occurred_at or datetime.now(UTC)

    def unfreeze(self):
        if not self.is_frozen:
            raise exceptions.MembershipNotFrozen()
        self.frozen_at = None


class AuthMethod(str, enum.Enum):
    TOKEN_AUTH = "token_auth"
    LEGACY_AUTH = "legacy_auth"


class Session:
    def __init__(
        self,
        session_token,
        application_id,
        user_id,
        issued_at,
        expires_at,
        ip_address,
        user_agent,
        auth_method,
        device_id,
        last_seen_at=None,
        disconnected_at=None,
        absolute_expires_at=None,
    ):
        self.session_token = session_token
        self.application_id = application_id
        self.user_id = user_id
        self.issued_at = issued_at
        self.expires_at = expires_at
        self.absolute_expires_at = absolute_expires_at or issued_at + SESSION_ABSOLUTE_LIFETIME
        self.ip_address = ip_address
        self.user_agent = user_agent
        self.auth_method = auth_method
        self.device_id = device_id
        self.last_seen_at = last_seen_at or issued_at
        self.disconnected_at = disconnected_at
        self.events = []

    def record_seen(self, seen_at=None):
        if self.disconnected_at is not None:
            raise exceptions.InvalidSessionToken()
        self.last_seen_at = seen_at or datetime.now(UTC)

    def disconnect(self, disconnected_at=None):
        occurred_at = disconnected_at or datetime.now(UTC)
        self.last_seen_at = occurred_at
        self.disconnected_at = occurred_at


@dataclass
class RequestSignatureData:
    signature: str
    timestamp: datetime
    nonce: str


@dataclass
class CanonicalRequest:
    http_method: str
    request_path: str
    query_string: str
    sorted_headers: str
    body_hash: str
    timestamp: datetime
    nonce: str

    def to_canonical_string(self):
        timestamp_unix = str(int(self.timestamp.timestamp()))
        return f"""{self.http_method}
{self.request_path}
{self.query_string}
{self.sorted_headers}
{self.body_hash}
{timestamp_unix}
{self.nonce}"""


@dataclass
class ResponseSignatureData:
    signature: str
    timestamp: datetime


@dataclass
class CanonicalResponse:
    status_code: int
    body_hash: str
    timestamp: datetime
    request_signature_data: RequestSignatureData | None

    def to_canonical_string(self):
        timestamp_unix = str(int(self.timestamp.timestamp()))
        if self.request_signature_data:
            request_signature_timestamp_unix = str(
                int(self.request_signature_data.timestamp.timestamp())
            )
            return f"""{self.status_code}
{self.body_hash}
{self.request_signature_data.signature}
{request_signature_timestamp_unix}
{self.request_signature_data.nonce}
{timestamp_unix}"""
        else:
            return f"{self.status_code}\n{self.body_hash}\n{timestamp_unix}"


def authenticate_application(identified_application, api_secret):
    if not hmac.compare_digest(identified_application.keys.api_secret, api_secret):
        raise exceptions.InvalidApplicationKeys()
    return identified_application


def authenticate_user(authenticated_application, session_token, session_repository):
    application = authenticated_application
    if getattr(application, "is_license_gate_frozen", False):
        raise exceptions.FrozenMembership()
    if (
        not application.settings.enable_token_auth
        and not application.settings.enable_legacy_auth
    ):
        raise exceptions.AuthMethodDisabled()
    session = session_repository.get(session_token)
    if not session:
        raise exceptions.InvalidSessionToken()
    if session.disconnected_at is not None:
        raise exceptions.InvalidSessionToken()
    if min(session.expires_at, session.absolute_expires_at) <= datetime.now(UTC):
        raise exceptions.SessionExpired()
    if session.application_id != application.id:
        raise exceptions.InvalidSessionToken()
    if (
        session.auth_method == AuthMethod.TOKEN_AUTH
        and not application.settings.enable_token_auth
    ):
        raise exceptions.AuthMethodDisabled()
    if (
        session.auth_method == AuthMethod.LEGACY_AUTH
        and not application.settings.enable_legacy_auth
    ):
        raise exceptions.AuthMethodDisabled()
    return session


def verify_request_signature(
    application, signature_data, canonical_request, signature_provider, nonce_manager
):
    if not application.settings.enable_request_signing:
        raise exceptions.RequestSigningDisabled()
    now = datetime.now(UTC)
    window = timedelta(seconds=REQUEST_SIGNING_WINDOW_SECONDS)
    if abs(now - signature_data.timestamp) > window:
        raise exceptions.SignatureTimestampOutOfWindow()
    nonce_key = f"{application.id}:{signature_data.nonce}"
    if nonce_manager.is_nonce_used(nonce_key):
        raise exceptions.NonceAlreadyUsed()
    canonical_string = canonical_request.to_canonical_string()
    expected_signature = signature_provider.generate_signature(
        canonical_string, application.keys.request_signing_key
    )
    if not signature_provider.verify_signature(
        expected_signature, signature_data.signature
    ):
        raise exceptions.InvalidRequestSignature()
    # Retain the nonce until the signed timestamp can no longer be accepted.
    expires_at = signature_data.timestamp + window + timedelta(seconds=1)
    if nonce_manager.store_nonce(nonce_key, expires_at) is False:
        raise exceptions.NonceAlreadyUsed()


def generate_response_signature(application, canonical_response, signature_provider):
    if not application.settings.enable_response_signing:
        raise exceptions.ResponseSigningDisabled()
    if (
        application.settings.enable_request_signing
        and canonical_response.request_signature_data is None
    ):
        raise exceptions.MissingRequestSignature()
    canonical_string = canonical_response.to_canonical_string()
    signature = signature_provider.generate_signature(
        canonical_string, application.keys.response_signing_key
    )
    return ResponseSignatureData(
        signature=signature, timestamp=canonical_response.timestamp
    )


def activate_license(license, user):
    if license.activated:
        raise exceptions.LicenseAlreadyActivated()
    adjustment = MembershipLicenseAdjustment(
        uuid4(), user.application_id, user.membership.id, license, datetime.now(UTC)
    )
    user.membership.adjust(adjustment)
    license.activated = True
    return adjustment


def freeze_activated_license(license, user, session_repository, occurred_at=None):
    if not license.activated:
        raise exceptions.LicenseNotActivated()
    user.membership.freeze(license.id, occurred_at)
    revoke_all_user_sessions(user, session_repository)


def unfreeze_activated_license(license, user, occurred_at=None):
    if not license.activated:
        raise exceptions.LicenseNotActivated()
    user.membership.unfreeze(license.id, occurred_at)


def bulk_adjust_memberships(
    users,
    adjustment_delta_minutes,
    set_lifetime,
    remove_lifetime,
    reason,
    effective_reference_time=None,
):
    if not users:
        return []
    if set_lifetime and remove_lifetime:
        raise exceptions.InvalidMembershipAdjustmentRequest(
            "Cannot set and remove lifetime at the same time"
        )
    if adjustment_delta_minutes is not None and set_lifetime:
        raise exceptions.InvalidMembershipAdjustmentRequest(
            "Cannot set both adjustment delta minutes and lifetime"
        )
    occurred_at = datetime.now(UTC)
    adjustments = []
    for user in users:
        adjustment = MembershipAdminBulkAdjustment(
            id=uuid4(),
            application_id=user.application_id,
            membership_id=user.membership.id,
            adjustment_delta_minutes=adjustment_delta_minutes,
            set_lifetime=set_lifetime,
            remove_lifetime=remove_lifetime,
            occurred_at=occurred_at,
            reason=reason,
        )
        try:
            user.membership.adjust(
                adjustment,
                effective_reference_time=effective_reference_time,
            )
            adjustments.append(adjustment)
        except exceptions.NoUpgradePossible:
            continue
    return adjustments


def store_file_from_temp(file, storage, temp_path):
    if file.processing_status != ProcessingStatus.PROCESSING:
        raise exceptions.InvalidFileProcessingStatus()
    storage_path, size_bytes = storage.move_to_storage(temp_path)
    file.mark_stored_plain(storage_path, size_bytes)
    return file


def encrypt_file(file, application_keys, file_storage, file_crypto):
    if file.processing_status != ProcessingStatus.PROCESSING:
        raise exceptions.InvalidFileProcessingStatus()
    file_bytes = file_storage.retrieve(file.storage_path)
    encrypted_file_bytes = file_crypto.encrypt_file(
        file_bytes, application_keys.files_encryption_key
    )
    file_storage.replace(file.storage_path, encrypted_file_bytes)
    file.mark_stored_encrypted(len(encrypted_file_bytes))
    return file


def decrypt_file(file, application_keys, file_storage, file_crypto):
    if file.processing_status != ProcessingStatus.PROCESSING:
        raise exceptions.InvalidFileProcessingStatus()
    encrypted_file_bytes = file_storage.retrieve(file.storage_path)
    decrypted_file_bytes = file_crypto.decrypt_file(
        encrypted_file_bytes, application_keys.files_encryption_key
    )
    file_storage.replace(file.storage_path, decrypted_file_bytes)
    file.mark_stored_plain(file.storage_path, len(decrypted_file_bytes))
    return file


def login(
    application,
    user,
    duration_in_seconds,
    ip_address,
    user_agent,
    auth_method,
    hardware_id,
    gpu_hardware_id,
    session_repository,
):
    if getattr(application, "is_license_gate_frozen", False):
        raise exceptions.FrozenMembership()
    if user.membership.is_frozen:
        raise exceptions.FrozenMembership()
    if not user.membership.is_active:
        raise exceptions.InactiveMembership()
    if application.settings.use_device_authentication:
        if hardware_id is None:
            raise exceptions.DeviceAuthenticationRequired()
        device = user.get_registered_device_by_hardware_id(hardware_id)
        if device:
            device.record_gpu_hardware_id(
                gpu_hardware_id, allow_legacy_fingerprint_variance=True
            )
        else:
            device = user.rebind_pending_device(hardware_id, gpu_hardware_id)
            if not device:
                device = user.register_device(hardware_id, gpu_hardware_id)
        active_sessions = session_repository.get_active_sessions_for_user(user.id)
        sessions_to_revoke = [s for s in active_sessions if s.device_id == device.id]
        for session in sessions_to_revoke:
            session_repository.delete(session)
            active_sessions.remove(session)
        if len(active_sessions) >= user.allowed_number_of_simultaneous_sessions:
            raise exceptions.MaximumNumberOfSimultaneousSessionsReached()
        device_id = device.id
    else:
        device_id = None
    issued_at = datetime.now(UTC)
    expires_at = issued_at + timedelta(seconds=duration_in_seconds)
    if not user.membership.is_lifetime:
        expires_at = min(expires_at, user.membership.active_until)
    session_token = secrets.token_urlsafe(32)
    return Session(
        session_token,
        user.application_id,
        user.id,
        issued_at,
        expires_at,
        ip_address,
        user_agent,
        auth_method,
        device_id,
    )


def rotate_session(session, user, duration_in_seconds):
    now = datetime.now(UTC)
    if session.disconnected_at is not None:
        raise exceptions.InvalidSessionToken()
    if min(session.expires_at, session.absolute_expires_at) <= now:
        raise exceptions.SessionExpired()
    if session.application_id != user.application_id or session.user_id != user.id:
        raise exceptions.InvalidSessionToken()
    if user.membership.is_frozen:
        raise exceptions.FrozenMembership()
    if not user.membership.is_active:
        raise exceptions.InactiveMembership()
    if user.membership.invalidates_session_issued_at(session.issued_at):
        raise exceptions.InvalidSessionToken()

    expires_at = min(
        now + timedelta(seconds=duration_in_seconds), session.absolute_expires_at
    )
    if not user.membership.is_lifetime:
        expires_at = min(expires_at, user.membership.active_until)

    return Session(
        session_token=secrets.token_urlsafe(32),
        application_id=session.application_id,
        user_id=session.user_id,
        issued_at=now,
        expires_at=expires_at,
        absolute_expires_at=session.absolute_expires_at,
        ip_address=session.ip_address,
        user_agent=session.user_agent,
        auth_method=session.auth_method,
        device_id=session.device_id,
    )


def logout(session_token, session_repository):
    session = session_repository.get(session_token)
    if session:
        session_repository.delete(session)


def ban_user(user, reason, decided_by, session_repository, ban_repository):
    from . import factories

    user_ban = factories.ban_factory(
        user.application_id, BanType.USER, str(user.id), reason, decided_by
    )
    revoke_all_user_sessions(user, session_repository)
    other_bans = _ban_all_user_identifiers(user, reason, decided_by, ban_repository)
    return [user_ban] + other_bans


def reban_user(user_ban, user, reason, decided_by, session_repository, ban_repository):
    user_ban.report(reason, decided_by)
    revoke_all_user_sessions(user, session_repository)
    other_bans = _ban_all_user_identifiers(user, reason, decided_by, ban_repository)
    return [user_ban] + other_bans


def revoke_all_user_sessions(user, session_repository):
    active_sessions = session_repository.get_active_sessions_for_user(user.id)
    for session in active_sessions:
        session_repository.delete(session)


def _ban_all_user_identifiers(user, reason, decided_by, ban_repository):
    related_reason = (
        f"Banned due to association with user {user.id} (Original reason: {reason})"
    )
    ip_addresses = [known_ip.ip_address for known_ip in user.known_ip_addresses]
    hardware_ids = [device.hardware_id for device in user.registered_devices]
    existing_ip_bans = {
        ban.identifier: ban
        for ban in ban_repository.get_ip_address_bans(user.application_id, ip_addresses)
    }
    existing_hardware_bans = {
        ban.identifier: ban
        for ban in ban_repository.get_hardware_id_bans(
            user.application_id, hardware_ids
        )
    }
    bans = []
    for known_ip in user.known_ip_addresses:
        ip_address_ban = existing_ip_bans.get(known_ip.ip_address)
        if not ip_address_ban:
            ip_address_ban = ban_ip_address(
                user.application_id, known_ip.ip_address, related_reason, decided_by
            )
            bans.append(ip_address_ban)
        else:
            ip_address_ban.report(related_reason, decided_by)
    for registered_device in user.registered_devices:
        hardware_id_ban = existing_hardware_bans.get(registered_device.hardware_id)
        if not hardware_id_ban:
            hardware_id_ban = ban_hardware_id(
                user.application_id,
                registered_device.hardware_id,
                related_reason,
                decided_by,
            )
            bans.append(hardware_id_ban)
        else:
            hardware_id_ban.report(related_reason, decided_by)
    return bans


def ban_ip_address(application_id, ip_address, reason, decided_by):
    from . import factories

    ban = factories.ban_factory(
        application_id, BanType.IP_ADDRESS, ip_address, reason, decided_by
    )
    return ban


def ban_hardware_id(application_id, hardware_id, reason, decided_by):
    from . import factories

    ban = factories.ban_factory(
        application_id, BanType.HARDWARE_ID, hardware_id, reason, decided_by
    )
    return ban


def ban_license(application_id, license_id, reason, decided_by):
    from . import factories

    ban = factories.ban_factory(
        application_id, BanType.LICENSE, str(license_id), reason, decided_by
    )
    return ban


def check_and_cross_ban_all_identifiers_in_request(
    application_id,
    ip_address,
    hardware_id,
    user,
    license_id,
    session_repository,
    ban_repository,
    reason_hint,
):
    existing_bans = ban_repository.get_bans_for_cross_ban(
        application_id, ip_address, hardware_id, user.id if user else None, license_id
    )
    banned_identifiers = []
    active_ip_ban = None
    active_hardware_ban = None
    active_user_ban = None
    active_license_ban = None
    existing_ip_ban = None
    existing_hardware_ban = None
    existing_user_ban = None
    existing_license_ban = None
    for ban in existing_bans:
        if (
            ban.type == BanType.IP_ADDRESS
            and ip_address
            and ban.identifier == ip_address
        ):
            existing_ip_ban = ban
            if ban.is_active:
                active_ip_ban = ban
                banned_identifiers.append(f"IP address {ip_address}")
        elif (
            ban.type == BanType.HARDWARE_ID
            and hardware_id
            and ban.identifier == hardware_id
        ):
            existing_hardware_ban = ban
            if ban.is_active:
                active_hardware_ban = ban
                banned_identifiers.append(f"hardware ID {hardware_id}")
        elif ban.type == BanType.USER and user and ban.identifier == str(user.id):
            existing_user_ban = ban
            if ban.is_active:
                active_user_ban = ban
                banned_identifiers.append(f"user {user.id}")
        elif (
            ban.type == BanType.LICENSE
            and license_id
            and ban.identifier == str(license_id)
        ):
            existing_license_ban = ban
            if ban.is_active:
                active_license_ban = ban
                banned_identifiers.append(f"license {license_id}")
    if not banned_identifiers:
        return "not_banned", []
    reason = f"Used together with banned {", ".join(banned_identifiers)}" + (
        f" ({reason_hint})" if reason_hint else ""
    )
    affected_bans = []
    if ip_address and not active_ip_ban:
        if existing_ip_ban:
            existing_ip_ban.report(reason, DecidedBy.SYSTEM)
            affected_bans.append(existing_ip_ban)
        else:
            new_ban = ban_ip_address(
                application_id, ip_address, reason, DecidedBy.SYSTEM
            )
            affected_bans.append(new_ban)
    if hardware_id and not active_hardware_ban:
        if existing_hardware_ban:
            existing_hardware_ban.report(reason, DecidedBy.SYSTEM)
            affected_bans.append(existing_hardware_ban)
        else:
            new_ban = ban_hardware_id(
                application_id, hardware_id, reason, DecidedBy.SYSTEM
            )
            affected_bans.append(new_ban)
    if user and not active_user_ban:
        if existing_user_ban:
            affected_bans.extend(
                reban_user(
                    existing_user_ban,
                    user,
                    reason,
                    DecidedBy.SYSTEM,
                    session_repository,
                    ban_repository,
                )
            )
        else:
            affected_bans.extend(
                ban_user(
                    user, reason, DecidedBy.SYSTEM, session_repository, ban_repository
                )
            )
    if license_id and not active_license_ban:
        if existing_license_ban:
            existing_license_ban.report(reason, DecidedBy.SYSTEM)
            affected_bans.append(existing_license_ban)
        else:
            new_ban = ban_license(application_id, license_id, reason, DecidedBy.SYSTEM)
            affected_bans.append(new_ban)
    return "banned", affected_bans
