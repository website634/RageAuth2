from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ban",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.Text(), nullable=False),
        sa.Column("identifier", sa.String(length=255), nullable=False),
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
            ["application_id"], ["application.id"], name="ban_application_id_fkey"
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name="ban_pkey"),
        sa.UniqueConstraint(
            "application_id",
            "type",
            "identifier",
            name="ban_application_id_type_identifier_key",
        ),
    )
    op.create_table(
        "ban_decision",
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("ban_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("decided_by", sa.Text(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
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
            name="ban_decision_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "ban_id"],
            ["ban.application_id", "ban.id"],
            name="ban_decision_application_id_ban_id_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "ban_id", "sequence", name="ban_decision_pkey"
        ),
    )


def downgrade():
    op.drop_table("ban_decision")
    op.drop_table("ban")
