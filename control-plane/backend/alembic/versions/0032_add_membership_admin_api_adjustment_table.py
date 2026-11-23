import sqlalchemy as sa
from alembic import op

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "membership_admin_api_adjustment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("adjustment_delta_minutes", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="membership_admin_api_adjustment_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "membership_id"],
            ["membership.application_id", "membership.id"],
            name="membership_admin_api_adj_application_id_membership_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["membership_adjustment.application_id", "membership_adjustment.id"],
            name="membership_admin_api_adjustment_application_id_id_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name="membership_admin_api_adjustment_pkey"
        ),
    )


def downgrade():
    op.drop_table("membership_admin_api_adjustment")
