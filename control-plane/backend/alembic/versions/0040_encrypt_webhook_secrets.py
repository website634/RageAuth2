import base64
import os
import stat

import sqlalchemy as sa
from alembic import op
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None

ENCRYPTED_SECRET_PREFIX = "enc:v1:"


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
    configured = _secret_setting("SECRET_CRYPTO_MASTER_KEY_B64")
    if not configured:
        production = os.environ.get("ENVIRONMENT", "development").lower() == "production"
        require_strong_secrets = (
            os.environ.get("REQUIRE_STRONG_SECRETS", "false").lower() == "true"
        )
        if production or require_strong_secrets:
            raise RuntimeError(
                "SECRET_CRYPTO_MASTER_KEY_B64 is required before encrypting "
                "webhook secrets"
            )
        configured = base64.b64encode(b"dev-secret-crypto-key-32-bytes!!").decode("utf-8")
    try:
        key = base64.b64decode(configured, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise ValueError("SECRET_CRYPTO_MASTER_KEY_B64 must be valid base64") from error
    if len(key) != 32:
        raise ValueError("SECRET_CRYPTO_MASTER_KEY_B64 must decode to exactly 32 bytes")
    return key


def _encrypt(value, key):
    if not value or value.startswith(ENCRYPTED_SECRET_PREFIX):
        return value
    iv = os.urandom(12)
    encrypted = AESGCM(key).encrypt(iv, value.encode("utf-8"), None)
    return ENCRYPTED_SECRET_PREFIX + base64.b64encode(iv + encrypted).decode("ascii")


def _decrypt(value, key):
    if not value or not value.startswith(ENCRYPTED_SECRET_PREFIX):
        return value
    raw = base64.b64decode(value.removeprefix(ENCRYPTED_SECRET_PREFIX))
    iv = raw[:12]
    encrypted = raw[12:]
    return AESGCM(key).decrypt(iv, encrypted, None).decode("utf-8")


def upgrade():
    op.alter_column("webhook", "secret", type_=sa.String(length=512))
    connection = op.get_bind()
    key = _master_key()
    rows = connection.execute(sa.text("SELECT application_id, id, secret FROM webhook")).mappings()
    for row in rows:
        encrypted_secret = _encrypt(row["secret"], key)
        if encrypted_secret != row["secret"]:
            connection.execute(
                sa.text(
                    """
                    UPDATE webhook
                    SET secret = :secret
                    WHERE application_id = :application_id AND id = :id
                    """
                ),
                {
                    "application_id": row["application_id"],
                    "id": row["id"],
                    "secret": encrypted_secret,
                },
            )


def downgrade():
    connection = op.get_bind()
    key = _master_key()
    rows = connection.execute(sa.text("SELECT application_id, id, secret FROM webhook")).mappings()
    for row in rows:
        plaintext_secret = _decrypt(row["secret"], key)
        connection.execute(
            sa.text(
                """
                UPDATE webhook
                SET secret = :secret
                WHERE application_id = :application_id AND id = :id
                """
            ),
            {
                "application_id": row["application_id"],
                "id": row["id"],
                "secret": plaintext_secret[:128],
            },
        )
    op.alter_column("webhook", "secret", type_=sa.String(length=128))
