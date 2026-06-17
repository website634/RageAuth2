import base64
import os
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def generate_key():
    return os.urandom(32)


def encrypt_key_bytes(plaintext_key, master_key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    iv = os.urandom(12)
    aesgcm = AESGCM(master_key)
    encrypted_data = aesgcm.encrypt(iv, plaintext_key, None)
    encrypted_with_iv = iv + encrypted_data
    return encrypted_with_iv


def upgrade():
    import authgate.config as config

    master_key = base64.b64decode(config.RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64)
    op.add_column(
        "application",
        sa.Column("response_signing_key", sa.LargeBinary(), nullable=True),
    )
    connection = op.get_bind()
    result = connection.execute(
        sa.text("SELECT id FROM application WHERE response_signing_key IS NULL")
    )
    applications = result.fetchall()
    for app in applications:
        plaintext_key = generate_key()
        encrypted_key = encrypt_key_bytes(plaintext_key, master_key)
        connection.execute(
            sa.text(
                "UPDATE application SET response_signing_key = :key WHERE id = :app_id"
            ),
            {"key": encrypted_key, "app_id": app.id},
        )
    op.alter_column(
        "application",
        "response_signing_key",
        existing_type=sa.LargeBinary(),
        nullable=False,
    )
    op.add_column(
        "application", sa.Column("enable_response_signing", sa.Boolean(), nullable=True)
    )
    op.execute("UPDATE application SET enable_response_signing = true")
    op.alter_column(
        "application",
        "enable_response_signing",
        existing_type=sa.Boolean(),
        nullable=False,
    )


def downgrade():
    op.drop_column("application", "enable_response_signing")
    op.drop_column("application", "response_signing_key")
