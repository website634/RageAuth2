from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "user_variable",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("value", sa.String(length=10000), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="user_variable_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name="user_variable_application_id_user_id_fkey",
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name="user_variable_pkey"),
        sa.UniqueConstraint(
            "application_id",
            "user_id",
            "name",
            name="user_variable_application_id_user_id_name_key",
        ),
    )


def downgrade():
    op.drop_table("user_variable")
