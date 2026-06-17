from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("user", sa.Column("is_deleted", sa.Boolean(), nullable=True))
    op.execute('UPDATE "user" SET is_deleted = false')
    op.alter_column("user", "is_deleted", nullable=False)


def downgrade():
    op.drop_column("user", "is_deleted")
