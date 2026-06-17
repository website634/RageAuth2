import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("task", sa.Column("result", postgresql.JSONB(), nullable=True))


def downgrade():
    op.drop_column("task", "result")
