from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "known_ip_address",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("ip_address", sa.String(length=45), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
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
            name="known_ip_address_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name="known_ip_address_application_id_user_id_fkey",
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name="known_ip_address_pkey"),
        sa.UniqueConstraint(
            "application_id",
            "user_id",
            "ip_address",
            name="known_ip_address_application_id_user_id_ip_address_key",
        ),
    )


def downgrade():
    op.drop_table("known_ip_address")
