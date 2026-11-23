from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Enum,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Table,
    Text,
    TypeDecorator,
    UniqueConstraint,
    Uuid,
    event,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import column_property, composite, registry, relationship
from authgate import config
from authgate.domain import admin, protection
from .background_tasks import model as background_tasks_model
from .key_crypto import CryptographyKeyCrypto

convention = {
    "ix": "%(column_0_label)s_idx",
    "uq": "%(table_name)s_%(column_0_N_name)s_key",
    "ck": "%(table_name)s_%(constraint_name)s_check",
    "fk": "%(table_name)s_%(column_0_N_name)s_fkey",
    "pk": "%(table_name)s_pkey",
}
registry = registry(metadata=MetaData(naming_convention=convention))


class EncryptedBytes(TypeDecorator):
    impl = LargeBinary
    cache_ok = False

    def __init__(self, master_key_b64, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.master_key_b64 = master_key_b64
        self._key_crypto_service = None

    @property
    def key_crypto_service(self):
        if self._key_crypto_service is None:
            self._key_crypto_service = CryptographyKeyCrypto(self.master_key_b64)
        return self._key_crypto_service

    def process_bind_param(self, value, dialect):
        if value is not None:
            return self.key_crypto_service.encrypt_key_bytes(value)
        return value

    def process_result_value(self, value, dialect):
        if value is not None:
            return self.key_crypto_service.decrypt_key_bytes(value)
        return value


application_table = Table(
    "application",
    registry.metadata,
    Column("id", Uuid()),
    Column("name", String(255), nullable=False),
    Column("api_key", String(32), nullable=False),
    Column("api_secret", String(32), nullable=False),
    Column("admin_api_key", String(32), nullable=False),
    Column("file_api_key", String(43), nullable=False),
    Column("allow_anonymous_access", Boolean, nullable=False),
    Column("enable_token_auth", Boolean, nullable=False),
    Column("enable_request_signing", Boolean, nullable=False),
    Column("enable_legacy_auth", Boolean, nullable=False),
    Column("use_device_authentication", Boolean, nullable=False),
    Column(
        "files_encryption_key",
        EncryptedBytes(config.FILE_CRYPTO_MASTER_KEY_B64),
        nullable=False,
    ),
    Column(
        "request_signing_key",
        EncryptedBytes(config.REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64),
        nullable=False,
    ),
    Column(
        "response_signing_key",
        EncryptedBytes(config.RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64),
        nullable=False,
    ),
    Column(
        "file_api_signing_key",
        EncryptedBytes(config.REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64),
        nullable=False,
    ),
    Column("enable_response_signing", Boolean, nullable=False),
    Column("license_gate_frozen_at", DateTime(timezone=True), nullable=True),
    Column("license_gate_updated_at", DateTime(timezone=True), nullable=True),
    Column("license_gate_revision", Uuid(), nullable=True),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("id"),
    UniqueConstraint("api_key"),
    UniqueConstraint("file_api_key"),
)
application_license_gate_membership_table = Table(
    "application_license_gate_membership",
    registry.metadata,
    Column("application_id", Uuid(), nullable=False),
    Column("membership_id", Uuid(), nullable=False),
    Column("user_id", Uuid(), nullable=False),
    Column("license_id", Uuid(), nullable=True),
    Column("gate_revision", Uuid(), nullable=False),
    Column("was_lifetime", Boolean, nullable=False),
    Column("active_until_at_freeze", DateTime(timezone=True), nullable=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "membership_id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "membership_id"],
        ["membership.application_id", "membership.id"],
    ),
    ForeignKeyConstraint(
        ["application_id", "user_id"],
        ["user.application_id", "user.id"],
    ),
    Index(
        "ix_application_license_gate_membership_revision",
        "application_id",
        "gate_revision",
    ),
)
application_license_gate_adjustment_table = Table(
    "application_license_gate_adjustment",
    registry.metadata,
    Column("application_id", Uuid(), nullable=False),
    Column("id", Uuid(), nullable=False),
    Column("gate_revision", Uuid(), nullable=False),
    Column("minutes", Integer, nullable=False),
    Column("reason", String(500), nullable=True),
    Column("finite_memberships_extended", Integer, nullable=False),
    Column("lifetime_memberships_skipped", Integer, nullable=False),
    Column(
        "created_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    CheckConstraint(
        "minutes > 0",
        name="ck_application_license_gate_adjustment_minutes_positive",
    ),
)
variable_table = Table(
    "variable",
    registry.metadata,
    Column("application_id", Uuid()),
    Column("name", String(64), nullable=False),
    Column("value", String(2000), nullable=False),
    Column("is_public", Boolean, nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "name"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
)
license_table = Table(
    "license",
    registry.metadata,
    Column("id", Uuid()),
    Column("application_id", Uuid()),
    Column("code", String(64), nullable=False),
    Column("is_credentials_license", Boolean, nullable=False),
    Column("limited_to_minutes", Integer),
    Column("note", Text, nullable=True),
    Column("is_banned", Boolean, nullable=False, server_default="false"),
    Column("activated", Boolean, nullable=False),
    Column("frozen_at", DateTime(timezone=True), nullable=True),
    Column("is_deleted", Boolean, nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    UniqueConstraint("application_id", "code"),
)
user_table = Table(
    "user",
    registry.metadata,
    Column("id", Uuid()),
    Column("application_id", Uuid()),
    Column("credentials_type", String(32), nullable=False),
    Column("username", String(255), nullable=True),
    Column("email", String(255), nullable=True),
    Column("password", String(255), nullable=True),
    Column("password_reset_token_hash", String(64), nullable=True),
    Column("password_reset_expires_at", DateTime(timezone=True), nullable=True),
    Column("license_id", Uuid(), nullable=True),
    Column("license_code", String(64), nullable=True),
    Column("allowed_number_of_devices", Integer, nullable=False),
    Column("allowed_number_of_simultaneous_sessions", Integer, nullable=False),
    Column("is_deleted", Boolean, nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "license_id"], ["license.application_id", "license.id"]
    ),
    UniqueConstraint("application_id", "username"),
)
device_table = Table(
    "device",
    registry.metadata,
    Column("id", Uuid()),
    Column("user_id", Uuid()),
    Column("application_id", Uuid()),
    Column("hardware_id", String(255), nullable=False),
    Column("gpu_hardware_id", String(255), nullable=True),
    Column("hardware_id_reset_at", DateTime(timezone=True), nullable=True),
    Column("registered_at", DateTime(timezone=True), nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "user_id"], ["user.application_id", "user.id"]
    ),
    UniqueConstraint("application_id", "user_id", "hardware_id"),
)
known_ip_address_table = Table(
    "known_ip_address",
    registry.metadata,
    Column("id", Uuid()),
    Column("user_id", Uuid()),
    Column("application_id", Uuid()),
    Column("ip_address", String(45), nullable=False),
    Column("last_seen_at", DateTime(timezone=True), nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "user_id"], ["user.application_id", "user.id"]
    ),
    UniqueConstraint("application_id", "user_id", "ip_address"),
)
membership_table = Table(
    "membership",
    registry.metadata,
    Column("id", Uuid()),
    Column("user_id", Uuid()),
    Column("application_id", Uuid()),
    Column("active_until", DateTime(timezone=True), nullable=True),
    Column("is_lifetime", Boolean, nullable=False),
    Column("frozen_at", DateTime(timezone=True), nullable=True),
    Column("frozen_by_license_id", Uuid(), nullable=True),
    Column("session_invalid_before", DateTime(timezone=True), nullable=True),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "user_id"], ["user.application_id", "user.id"]
    ),
    ForeignKeyConstraint(
        ["application_id", "frozen_by_license_id"],
        ["license.application_id", "license.id"],
    ),
    CheckConstraint(
        "(frozen_at IS NULL AND frozen_by_license_id IS NULL) OR "
        "(frozen_at IS NOT NULL AND frozen_by_license_id IS NOT NULL)",
        name="ck_membership_freeze_state_complete",
    ),
    UniqueConstraint("application_id", "user_id"),
)
membership_adjustment_table = Table(
    "membership_adjustment",
    registry.metadata,
    Column("id", Uuid()),
    Column("membership_id", Uuid()),
    Column("application_id", Uuid()),
    Column("type", String(16), nullable=False),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("minutes", Integer),
    Column("grants_lifetime_access", Boolean, nullable=False),
    Column("revokes_lifetime_access", Boolean, nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "membership_id"],
        ["membership.application_id", "membership.id"],
    ),
)
membership_license_adjustment_table = Table(
    "membership_license_adjustment",
    registry.metadata,
    Column("id", Uuid()),
    Column("membership_id", Uuid()),
    Column("application_id", Uuid()),
    Column("license_id", Uuid(), nullable=False),
    Column("revoked_at", DateTime(timezone=True), nullable=True),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "membership_id"],
        ["membership.application_id", "membership.id"],
    ),
    ForeignKeyConstraint(
        ["application_id", "id"],
        ["membership_adjustment.application_id", "membership_adjustment.id"],
    ),
    ForeignKeyConstraint(
        ["application_id", "license_id"], ["license.application_id", "license.id"]
    ),
)
membership_admin_bulk_adjustment_table = Table(
    "membership_admin_bulk_adjustment",
    registry.metadata,
    Column("id", Uuid()),
    Column("membership_id", Uuid()),
    Column("application_id", Uuid()),
    Column("adjustment_delta_minutes", Integer, nullable=True),
    Column("set_lifetime", Boolean, nullable=False),
    Column("remove_lifetime", Boolean, nullable=False),
    Column("reason", String(500), nullable=True),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "membership_id"],
        ["membership.application_id", "membership.id"],
    ),
    ForeignKeyConstraint(
        ["application_id", "id"],
        ["membership_adjustment.application_id", "membership_adjustment.id"],
    ),
)
membership_admin_api_adjustment_table = Table(
    "membership_admin_api_adjustment",
    registry.metadata,
    Column("id", Uuid()),
    Column("membership_id", Uuid()),
    Column("application_id", Uuid()),
    Column("adjustment_delta_minutes", Integer, nullable=False),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "membership_id"],
        ["membership.application_id", "membership.id"],
    ),
    ForeignKeyConstraint(
        ["application_id", "id"],
        ["membership_adjustment.application_id", "membership_adjustment.id"],
    ),
)
membership_license_deleted_adjustment_table = Table(
    "membership_license_deleted_adjustment",
    registry.metadata,
    Column("id", Uuid()),
    Column("membership_id", Uuid()),
    Column("application_id", Uuid()),
    Column("license_id", Uuid(), nullable=False),
    Column("license_limited_to_minutes", Integer, nullable=True),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "membership_id"],
        ["membership.application_id", "membership.id"],
    ),
    ForeignKeyConstraint(
        ["application_id", "id"],
        ["membership_adjustment.application_id", "membership_adjustment.id"],
    ),
    ForeignKeyConstraint(
        ["application_id", "license_id"], ["license.application_id", "license.id"]
    ),
)
admin_table = Table(
    "admin",
    registry.metadata,
    Column("id", Uuid()),
    Column("time_zone", String(64), nullable=False),
    Column("date_format", String(10), nullable=False),
    Column("time_format", String(10), nullable=False),
    Column("is_onboarded", Boolean, nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("id"),
)
file_table = Table(
    "file",
    registry.metadata,
    Column("id", Uuid()),
    Column("application_id", Uuid()),
    Column("name", String(255), nullable=False),
    Column("is_public", Boolean, nullable=False),
    Column(
        "processing_status", Enum(protection.model.ProcessingStatus), nullable=False
    ),
    Column("storage_status", Enum(protection.model.StorageStatus), nullable=False),
    Column("mime_type", String(255), nullable=False),
    Column("size_bytes", Integer, nullable=True),
    Column("storage_path", Text, nullable=True),
    Column("original_filename", String(255), nullable=False),
    Column("store_encrypted", Boolean, nullable=False),
    Column("source", Enum(protection.model.FileSource), nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    UniqueConstraint("application_id", "name"),
)
task_table = Table(
    "task",
    registry.metadata,
    Column("id", Uuid()),
    Column("type", String(32), nullable=False),
    Column("command_data", JSONB, nullable=False),
    Column("status", Enum(background_tasks_model.TaskStatus), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    Column("started_at", DateTime(timezone=True), nullable=True),
    Column("finished_at", DateTime(timezone=True), nullable=True),
    Column("error", String(2000), nullable=True),
    Column("result", JSONB, nullable=True),
    Column("visible_to_user", Boolean, nullable=False),
    PrimaryKeyConstraint("id"),
)
ban_table = Table(
    "ban",
    registry.metadata,
    Column("id", Uuid()),
    Column("application_id", Uuid()),
    Column("type", Text, nullable=False),
    Column("identifier", String(255), nullable=False),
    Column("is_deleted", Boolean, nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    Index(
        "ban_application_id_type_identifier_active_key",
        "application_id",
        "type",
        "identifier",
        unique=True,
        postgresql_where=Column("is_deleted") == False,
    ),
)
ban_decision_table = Table(
    "ban_decision",
    registry.metadata,
    Column("sequence", Integer()),
    Column("ban_id", Uuid()),
    Column("application_id", Uuid()),
    Column("status", Text, nullable=False),
    Column("reason", Text, nullable=True),
    Column("decided_by", Text, nullable=False),
    Column("decided_at", DateTime(timezone=True), nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "ban_id", "sequence"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "ban_id"], ["ban.application_id", "ban.id"]
    ),
)
user_variable_table = Table(
    "user_variable",
    registry.metadata,
    Column("id", Uuid()),
    Column("application_id", Uuid()),
    Column("user_id", Uuid()),
    Column("name", String(64), nullable=False),
    Column("value", Text, nullable=False),
    Column(
        "created_at", DateTime(timezone=True), nullable=False, server_default=func.now()
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    ),
    PrimaryKeyConstraint("application_id", "id"),
    ForeignKeyConstraint(["application_id"], ["application.id"]),
    ForeignKeyConstraint(
        ["application_id", "user_id"], ["user.application_id", "user.id"]
    ),
    UniqueConstraint("application_id", "user_id", "name"),
)


def start_mappers():
    registry.map_imperatively(
        protection.model.Application,
        application_table,
        properties={
            "variables": relationship(
                "Variable", lazy="joined", cascade="all, delete-orphan"
            ),
            "keys": composite(
                protection.model.ApplicationKeys,
                application_table.c.api_key,
                application_table.c.api_secret,
                application_table.c.files_encryption_key,
                application_table.c.request_signing_key,
                application_table.c.response_signing_key,
                application_table.c.admin_api_key,
                application_table.c.file_api_key,
                application_table.c.file_api_signing_key,
            ),
            "settings": composite(
                protection.model.ApplicationSettings,
                application_table.c.allow_anonymous_access,
                application_table.c.enable_token_auth,
                application_table.c.enable_request_signing,
                application_table.c.enable_response_signing,
                application_table.c.enable_legacy_auth,
                application_table.c.use_device_authentication,
            ),
        },
    )
    registry.map_imperatively(protection.model.Variable, variable_table)
    registry.map_imperatively(protection.model.License, license_table)
    registry.map_imperatively(protection.model.File, file_table)
    registry.map_imperatively(protection.model.Device, device_table)
    registry.map_imperatively(protection.model.KnownIpAddress, known_ip_address_table)

    def _create_credentials(cred_type, username, password, license_code):
        if cred_type == "username_password":
            return protection.model.UsernamePasswordCredentials(username, password)
        elif cred_type == "license_code":
            return protection.model.LicenseCodeCredentials(license_code)
        else:
            raise ValueError(f"Unknown credentials type: {cred_type}")

    protection.model.UsernamePasswordCredentials.__composite_values__ = lambda obj: (
        obj.type,
        obj.username,
        obj.password,
        None,
    )
    protection.model.LicenseCodeCredentials.__composite_values__ = lambda obj: (
        obj.type,
        None,
        None,
        obj.license_code,
    )
    registry.map_imperatively(
        protection.model.User,
        user_table,
        properties={
            "membership": relationship("Membership", lazy="joined", uselist=False),
            "registered_devices": relationship(
                "Device",
                lazy="joined",
                cascade="all, delete-orphan",
                order_by="Device.registered_at.asc()",
            ),
            "known_ip_addresses": relationship(
                "KnownIpAddress",
                lazy="joined",
                cascade="all, delete-orphan",
                order_by="KnownIpAddress.last_seen_at.desc()",
            ),
            "credentials": composite(
                _create_credentials,
                user_table.c.credentials_type,
                user_table.c.username,
                user_table.c.password,
                user_table.c.license_code,
            ),
        },
    )
    registry.map_imperatively(
        protection.model.Membership,
        membership_table,
        properties={
            "adjustments": relationship(
                "MembershipAdjustment",
                lazy="joined",
                order_by="MembershipAdjustment.occurred_at.asc()",
            )
        },
    )
    adjustment_mapper = registry.map_imperatively(
        protection.model.MembershipAdjustment,
        membership_adjustment_table,
        polymorphic_on="type",
        polymorphic_abstract=True,
    )
    registry.map_imperatively(
        protection.model.MembershipLicenseAdjustment,
        membership_license_adjustment_table,
        polymorphic_identity="license",
        inherits=adjustment_mapper,
        properties={
            "license": relationship("License", lazy="joined"),
            "membership_id": column_property(
                membership_adjustment_table.c.membership_id,
                membership_license_adjustment_table.c.membership_id,
            ),
        },
    )
    registry.map_imperatively(
        protection.model.MembershipAdminBulkAdjustment,
        membership_admin_bulk_adjustment_table,
        polymorphic_identity="bulk",
        inherits=adjustment_mapper,
        properties={
            "membership_id": column_property(
                membership_adjustment_table.c.membership_id,
                membership_admin_bulk_adjustment_table.c.membership_id,
            )
        },
    )
    registry.map_imperatively(
        protection.model.MembershipAdminApiAdjustment,
        membership_admin_api_adjustment_table,
        polymorphic_identity="admin_api",
        inherits=adjustment_mapper,
        properties={
            "membership_id": column_property(
                membership_adjustment_table.c.membership_id,
                membership_admin_api_adjustment_table.c.membership_id,
            )
        },
    )
    registry.map_imperatively(
        protection.model.LicenseDeletedMembershipAdjustment,
        membership_license_deleted_adjustment_table,
        polymorphic_identity="license_deleted",
        inherits=adjustment_mapper,
        properties={
            "membership_id": column_property(
                membership_adjustment_table.c.membership_id,
                membership_license_deleted_adjustment_table.c.membership_id,
            )
        },
    )
    registry.map_imperatively(
        admin.model.Admin,
        admin_table,
        properties={
            "settings": composite(
                admin.model.AdminSettings,
                admin_table.c.time_zone,
                admin_table.c.date_format,
                admin_table.c.time_format,
            )
        },
    )
    registry.map_imperatively(background_tasks_model.Task, task_table)
    registry.map_imperatively(protection.model.BanDecision, ban_decision_table)
    registry.map_imperatively(
        protection.model.Ban,
        ban_table,
        properties={
            "decisions": relationship(
                "BanDecision",
                lazy="joined",
                cascade="all, delete-orphan",
                order_by="BanDecision.sequence.asc()",
            )
        },
    )
    registry.map_imperatively(protection.model.UserVariable, user_variable_table)

    def init_events(target, context):
        target.events = []

    AGGREGATES = [
        protection.model.Application,
        protection.model.License,
        protection.model.User,
        protection.model.File,
        protection.model.Ban,
        protection.model.UserVariable,
        admin.model.Admin,
    ]
    for aggregate in AGGREGATES:
        event.listen(aggregate, "load", init_events)
