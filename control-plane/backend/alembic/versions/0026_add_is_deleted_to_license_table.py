from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("license", sa.Column("is_deleted", sa.Boolean(), nullable=True))
    op.execute("UPDATE license SET is_deleted = false")
    op.alter_column("license", "is_deleted", nullable=False)


def downgrade():
    op.drop_column("license", "is_deleted")
