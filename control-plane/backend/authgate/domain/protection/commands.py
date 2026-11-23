from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID
from authgate.domain.commands import Command
from authgate.domain.protection import license_codes, model


@dataclass
class CreateApplication(Command):
    name: str


@dataclass
class UpdateApplication(Command):
    @dataclass
    class ApplicationSettings:
        allow_anonymous_access: bool
        enable_token_auth: bool
        enable_request_signing: bool
        enable_response_signing: bool
        enable_legacy_auth: bool
        use_device_authentication: bool

    application_id: UUID
    name: str
    settings: ApplicationSettings


@dataclass
class RegenerateApiSecret(Command):
    application_id: UUID


@dataclass
class RegenerateFilesEncryptionKey(Command):
    application_id: UUID


@dataclass
class RegenerateRequestSigningKey(Command):
    application_id: UUID


@dataclass
class RegenerateResponseSigningKey(Command):
    application_id: UUID


@dataclass
class RegenerateAdminApiKey(Command):
    application_id: UUID


@dataclass
class RegenerateFileApiCredentials(Command):
    application_id: UUID


@dataclass
class CreateLicense(Command):
    application_id: UUID
    code: str
    is_credentials_license: bool
    limited_to_minutes: int | None
    license_type_id: UUID | None = None


@dataclass
class UpdateLicense(Command):
    id: UUID
    application_id: UUID
    code: str
    is_credentials_license: bool
    limited_to_minutes: int | None
    license_type_id: UUID | None = None


@dataclass
class DeleteLicense(Command):
    id: UUID
    application_id: UUID
    revoke_granted_time: bool


@dataclass
class BulkDeleteLicenses(Command):
    application_id: UUID
    license_ids: list[UUID]
    revoke_granted_time: bool


@dataclass
class GenerateLicensesInBulk(Command):
    application_id: UUID
    is_credentials_license: bool
    limited_to_minutes: int | None
    number_of_licenses: int
    license_type_id: UUID | None = None
    code_prefix: str = ""
    code_pattern: str = license_codes.DEFAULT_LICENSE_CODE_PATTERN
    code_character_set: str = license_codes.DEFAULT_LICENSE_CODE_CHARACTER_SET
    note: str | None = None
    reseller_id: UUID | None = None


@dataclass
class CreateUser(Command):
    application_id: UUID
    username: str
    password: str


@dataclass
class UpdateUser(Command):
    @dataclass
    class UserVariableUpsert:
        id: UUID | None
        name: str
        value: str

    application_id: UUID
    user_id: UUID
    allowed_number_of_devices: int
    allowed_number_of_simultaneous_sessions: int
    devices_to_unregister: list[UUID]
    user_variables_to_delete: list[UUID]
    user_variables_to_upsert: list[UserVariableUpsert]


@dataclass
class DeleteUser(Command):
    application_id: UUID
    user_id: UUID


@dataclass
class ChangeUserPassword(Command):
    application_id: UUID
    user_id: UUID
    new_password: str


@dataclass
class BanUser(Command):
    application_id: UUID
    user_id: UUID
    reason: str | None


@dataclass
class CreateVariable(Command):
    application_id: UUID
    name: str
    value: str
    is_public: bool


@dataclass
class UpdateVariable(Command):
    application_id: UUID
    current_name: str
    name: str
    value: str
    is_public: bool


@dataclass
class DeleteVariable(Command):
    application_id: UUID
    name: str


@dataclass
class CreateBan(Command):
    application_id: UUID
    type: Literal[model.BanType.IP_ADDRESS, model.BanType.HARDWARE_ID]
    identifier: str
    reason: str | None


@dataclass
class DeleteBan(Command):
    application_id: UUID
    ban_id: UUID


@dataclass
class BulkDeleteBans(Command):
    application_id: UUID
    ban_ids: list[UUID]


@dataclass
class Report(Command):
    application_id: UUID
    ban_id: UUID
    reason: str | None


@dataclass
class Unban(Command):
    application_id: UUID
    ban_id: UUID
    reason: str | None


@dataclass
class SignUpWithUsernamePassword(Command):
    application_id: UUID
    username: str
    password: str
    email: str | None
    ip_address: str
    hardware_id: str | None
    gpu_hardware_id: str | None


@dataclass
class SignUpWithLicenseCode(Command):
    application_id: UUID
    code: str
    ip_address: str
    hardware_id: str | None
    gpu_hardware_id: str | None


@dataclass
class ActivateLicenseAsUser(Command):
    application_id: UUID
    username: str
    password: str
    code: str
    ip_address: str


@dataclass
class ActivateLicenseAsAdmin(Command):
    license_id: UUID
    application_id: UUID
    user_id: UUID


@dataclass
class FreezeLicense(Command):
    license_id: UUID
    application_id: UUID


@dataclass
class UnfreezeLicense(Command):
    license_id: UUID
    application_id: UUID


@dataclass
class BulkAdjustMemberships(Command):
    application_id: UUID
    user_ids: list[UUID]
    adjustment_delta_minutes: int | None
    set_lifetime: bool
    remove_lifetime: bool
    reason: str | None = None


@dataclass
class AdminApiAdjustUserMembershipTime(Command):
    application_id: UUID
    user_id: UUID
    adjustment_delta_minutes: int
    effective_reference_time: datetime | None = None


@dataclass
class FreezeApplicationLicenseGate(Command):
    application_id: UUID


@dataclass
class UnfreezeApplicationLicenseGate(Command):
    application_id: UUID


@dataclass
class AddTimeToFrozenApplicationLicenses(Command):
    application_id: UUID
    operation_id: UUID
    minutes: int
    reason: str | None = None


@dataclass
class BulkDeleteUsers(Command):
    application_id: UUID
    user_ids: list[UUID]


@dataclass
class BulkSetUserVariable(Command):
    application_id: UUID
    user_ids: list[UUID]
    name: str
    value: str


@dataclass
class BulkDeleteUserVariable(Command):
    application_id: UUID
    user_ids: list[UUID]
    name: str


@dataclass
class CreateFile(Command):
    application_id: UUID
    name: str
    mime_type: str
    is_public: bool
    original_filename: str
    store_encrypted: bool
    source: model.FileSource


@dataclass
class ProcessFile(Command):
    file_id: UUID
    application_id: UUID
    temp_file_path: str | None


@dataclass
class UpdateFile(Command):
    @dataclass
    class NewFile:
        new_original_filename: str
        new_mime_type: str

    file_id: UUID
    application_id: UUID
    name: str
    is_public: bool
    new_file: NewFile | None
    store_encrypted: bool
    source: model.FileSource
    rotate_file_id: bool = False


@dataclass
class DeleteFile(Command):
    file_id: UUID
    application_id: UUID


@dataclass
class Login(Command):
    application_id: UUID
    credentials: model.Credentials
    duration_in_seconds: int
    ip_address: str
    user_agent: str
    auth_method: model.AuthMethod
    hardware_id: str | None
    gpu_hardware_id: str | None


@dataclass
class Logout(Command):
    application_id: UUID
    session_token: str


@dataclass
class RotateSession(Command):
    application_id: UUID
    session_token: str
    duration_in_seconds: int


@dataclass
class IdentifyApplication(Command):
    api_key: str


@dataclass
class VerifyRequestSignature(Command):
    identified_application: model.Application
    signature_data: model.RequestSignatureData
    canonical_request: model.CanonicalRequest


@dataclass
class GenerateResponseSignature(Command):
    authenticated_application: model.Application
    canonical_response: model.CanonicalResponse


@dataclass
class AuthenticateApplication(Command):
    identified_application: model.Application
    api_secret: str


@dataclass
class AuthenticateUser(Command):
    authenticated_application: model.Application
    session_token: str
    ip_address: str


@dataclass
class RecordIpAddress(Command):
    application_id: UUID
    user_id: UUID
    ip_address: str


@dataclass
class ResetDevices(Command):
    application_id: UUID
    credentials: model.Credentials


@dataclass
class CheckAnonymousIpBan(Command):
    application_id: UUID
    ip_address: str


@dataclass
class SetUserVariable(Command):
    application_id: UUID
    user_id: UUID
    name: str
    value: str
