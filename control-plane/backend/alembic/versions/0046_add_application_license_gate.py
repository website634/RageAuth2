import sqlalchemy as sa
from alembic import op

revision = "0046"
down_revision = "0045"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "application",
        sa.Column("license_gate_frozen_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "application",
        sa.Column("license_gate_updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "application",
        sa.Column("license_gate_revision", sa.Uuid(), nullable=True),
    )
    op.create_table(
        "application_license_gate_membership",
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("license_id", sa.Uuid(), nullable=True),
        sa.Column("gate_revision", sa.Uuid(), nullable=False),
        sa.Column("was_lifetime", sa.Boolean(), nullable=False),
        sa.Column(
            "active_until_at_freeze",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint(
            "application_id",
            "membership_id",
            name="pk_application_license_gate_membership",
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="fk_application_license_gate_membership_application",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "membership_id"],
            ["membership.application_id", "membership.id"],
            name="fk_application_license_gate_membership_membership",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name="fk_application_license_gate_membership_user",
        ),
    )
    op.create_index(
        "ix_application_license_gate_membership_revision",
        "application_license_gate_membership",
        ["application_id", "gate_revision"],
    )
    op.create_table(
        "application_license_gate_adjustment",
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("gate_revision", sa.Uuid(), nullable=False),
        sa.Column("minutes", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("finite_memberships_extended", sa.Integer(), nullable=False),
        sa.Column("lifetime_memberships_skipped", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint(
            "application_id",
            "id",
            name="pk_application_license_gate_adjustment",
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="fk_application_license_gate_adjustment_application",
        ),
        sa.CheckConstraint(
            "minutes > 0",
            name="ck_application_license_gate_adjustment_minutes_positive",
        ),
    )


def downgrade():
    op.drop_table("application_license_gate_adjustment")
    op.drop_index(
        "ix_application_license_gate_membership_revision",
        table_name="application_license_gate_membership",
    )
    op.drop_table("application_license_gate_membership")
    op.drop_column("application", "license_gate_revision")
    op.drop_column("application", "license_gate_updated_at")
    op.drop_column("application", "license_gate_frozen_at")
