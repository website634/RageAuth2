import sqlalchemy as sa
from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column(
        "user_variable",
        "value",
        existing_type=sa.String(length=10000),
        type_=sa.Text(),
        existing_nullable=False,
    )


def downgrade():
    op.alter_column(
        "user_variable",
        "value",
        existing_type=sa.Text(),
        type_=sa.String(length=10000),
        existing_nullable=False,
    )
