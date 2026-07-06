import sqlalchemy as sa
from alembic import op

revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "reseller",
        sa.Column("balance_cents", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "reseller",
        sa.Column(
            "total_balance_added_cents",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )

    op.create_table(
        "seller_settings",
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("default_license_type_id", sa.Uuid(), nullable=True),
        sa.Column("max_keys_per_generation", sa.Integer(), nullable=True),
        sa.Column(
            "license_generation_cost_cents",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
        sa.Column(
            "allow_hwid_reset",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column(
            "allow_add_time",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column(
            "allow_view_user_hwid",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column(
            "allow_view_user_ips",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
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
            name="seller_settings_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "default_license_type_id"],
            ["license_type.application_id", "license_type.id"],
            name="seller_settings_default_license_type_fkey",
        ),
        sa.PrimaryKeyConstraint("application_id", name="seller_settings_pkey"),
    )


def downgrade():
    op.drop_table("seller_settings")
    op.drop_column("reseller", "total_balance_added_cents")
    op.drop_column("reseller", "balance_cents")
