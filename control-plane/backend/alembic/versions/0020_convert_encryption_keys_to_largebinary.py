from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column(
        "application",
        "request_signing_key",
        existing_type=sa.Text(),
        type_=sa.LargeBinary(),
        existing_nullable=False,
        postgresql_using="request_signing_key::bytea",
    )
    op.alter_column(
        "application",
        "files_encryption_key",
        existing_type=sa.Text(),
        type_=sa.LargeBinary(),
        existing_nullable=False,
        postgresql_using="files_encryption_key::bytea",
    )


def downgrade():
    op.alter_column(
        "application",
        "request_signing_key",
        existing_type=sa.LargeBinary(),
        type_=sa.Text(),
        existing_nullable=False,
        postgresql_using="encode(request_signing_key, 'escape')",
    )
    op.alter_column(
        "application",
        "files_encryption_key",
        existing_type=sa.LargeBinary(),
        type_=sa.Text(),
        existing_nullable=False,
        postgresql_using="encode(files_encryption_key, 'escape')",
    )
