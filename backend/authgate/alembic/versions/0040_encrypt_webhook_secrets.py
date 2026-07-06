import base64
import os

import sqlalchemy as sa
from alembic import op
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None

ENCRYPTED_SECRET_PREFIX = "enc:v1:"


def _master_key():
    configured = os.environ.get("SECRET_CRYPTO_MASTER_KEY_B64")
    if not configured:
        configured = base64.b64encode(b"dev-secret-crypto-key-32-bytes!!").decode("utf-8")
    key = base64.b64decode(configured)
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
