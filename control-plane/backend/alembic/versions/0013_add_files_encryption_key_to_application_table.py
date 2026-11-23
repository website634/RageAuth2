from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "application", sa.Column("files_encryption_key", sa.Text(), nullable=True)
    )
    connection = op.get_bind()
    result = connection.execute(
        sa.text("SELECT id FROM application WHERE files_encryption_key IS NULL")
    )
    applications = result.fetchall()
    if applications:
        from authgate.adapters.file_crypto import CryptographyFileCrypto

        file_crypto = CryptographyFileCrypto()
        for app in applications:
            encryption_key = file_crypto.generate_key()
            connection.execute(
                sa.text(
                    "UPDATE application SET files_encryption_key = :key WHERE id = :app_id"
                ),
                {"key": encryption_key, "app_id": app.id},
            )
    op.alter_column("application", "files_encryption_key", nullable=False)


def downgrade():
    op.drop_column("application", "files_encryption_key")
