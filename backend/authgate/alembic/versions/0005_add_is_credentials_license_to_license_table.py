from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "license", sa.Column("is_credentials_license", sa.Boolean(), nullable=True)
    )
    conn = op.get_bind()
    conn.execute(
        sa.text(
            "UPDATE license SET is_credentials_license = false WHERE is_credentials_license IS NULL"
        )
    )
    op.alter_column("license", "is_credentials_license", nullable=False)


def downgrade():
    op.drop_column("license", "is_credentials_license")
