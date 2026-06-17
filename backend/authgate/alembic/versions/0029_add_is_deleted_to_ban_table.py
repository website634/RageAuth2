from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("ban", sa.Column("is_deleted", sa.Boolean(), nullable=True))
    op.execute("UPDATE ban SET is_deleted = false")
    op.alter_column("ban", "is_deleted", nullable=False)


def downgrade():
    op.drop_column("ban", "is_deleted")
