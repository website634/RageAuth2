import base64
import os
import secrets
import stat

import sqlalchemy as sa
from alembic import op
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None


def _secret_setting(name, maximum_bytes=16 * 1024):
    inline_value = os.environ.get(name)
    file_path = os.environ.get(f"{name}_FILE", "").strip()
    if inline_value is not None and file_path:
        raise RuntimeError(f"{name} and {name}_FILE cannot both be configured")
    if inline_value is not None:
        return inline_value
    if not file_path:
        return None
    if not os.path.isabs(file_path):
        raise RuntimeError(f"{name}_FILE must be an absolute path")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(
        os, "O_NOFOLLOW", 0
    )
    try:
        descriptor = os.open(file_path, flags)
        try:
            details = os.fstat(descriptor)
            value = os.read(descriptor, maximum_bytes + 2)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RuntimeError(f"Unable to read {name}_FILE") from error

    production = os.environ.get("ENVIRONMENT", "development").lower() == "production"
    if (
        not stat.S_ISREG(details.st_mode)
        or len(value) < 1
        or len(value) > maximum_bytes + 1
        or (production and os.name != "nt" and details.st_mode & 0o077)
    ):
        raise RuntimeError(f"{name}_FILE is unsafe")
    value = value.rstrip(b"\r\n")
    if not value or b"\x00" in value or b"\r" in value or b"\n" in value:
        raise RuntimeError(f"{name}_FILE must contain one non-empty value")
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"{name}_FILE must contain UTF-8") from error


def _master_key():
    configured = _secret_setting("REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64")
    if not configured:
        production = (
            os.environ.get("ENVIRONMENT", "development").lower() == "production"
        )
        require_strong_secrets = (
            os.environ.get("REQUIRE_STRONG_SECRETS", "false").lower() == "true"
        )
        if production or require_strong_secrets:
            raise RuntimeError(
                "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64 is required before "
                "creating file API credentials"
            )
        configured = base64.b64encode(b"dev-request-signing-key-32bytes!").decode(
            "utf-8"
        )
    try:
        key = base64.b64decode(configured, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise ValueError(
            "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64 must be valid base64"
        ) from error
    if len(key) != 32:
        raise ValueError(
            "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64 must decode to 32 bytes"
        )
    return key


def _generate_file_api_key():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return "fk_" + "".join(secrets.choice(alphabet) for _ in range(40))


def _encrypt_signing_key(signing_key, master_key):
    iv = os.urandom(12)
    return iv + AESGCM(master_key).encrypt(iv, signing_key, None)


def upgrade():
    op.add_column(
        "application", sa.Column("file_api_key", sa.String(length=43), nullable=True)
    )
    op.add_column(
        "application",
        sa.Column("file_api_signing_key", sa.LargeBinary(), nullable=True),
    )

    connection = op.get_bind()
    master_key = _master_key()
    rows = connection.execute(sa.text("SELECT id FROM application")).mappings().all()
    used_keys = set()
    for row in rows:
        file_api_key = _generate_file_api_key()
        while file_api_key in used_keys:
            file_api_key = _generate_file_api_key()
        used_keys.add(file_api_key)
        encrypted_signing_key = _encrypt_signing_key(os.urandom(32), master_key)
        connection.execute(
            sa.text("""
                UPDATE application
                SET file_api_key = :file_api_key,
                    file_api_signing_key = :file_api_signing_key
                WHERE id = :application_id
                """),
            {
                "application_id": row["id"],
                "file_api_key": file_api_key,
                "file_api_signing_key": encrypted_signing_key,
            },
        )

    op.alter_column("application", "file_api_key", nullable=False)
    op.alter_column("application", "file_api_signing_key", nullable=False)
    op.create_unique_constraint(
        "uq_application_file_api_key", "application", ["file_api_key"]
    )


def downgrade():
    op.drop_constraint("uq_application_file_api_key", "application", type_="unique")
    op.drop_column("application", "file_api_signing_key")
    op.drop_column("application", "file_api_key")
