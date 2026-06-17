import sqlalchemy as sa
from alembic import op

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "membership_license_deleted_adjustment",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("license_id", sa.Uuid(), nullable=False),
        sa.Column("license_limited_to_minutes", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="membership_license_deleted_adjustment_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "membership_id"],
            ["membership.application_id", "membership.id"],
            name="membership_license_deleted_adj_application_id_membership_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["membership_adjustment.application_id", "membership_adjustment.id"],
            name="membership_license_deleted_adjustment_application_id_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "license_id"],
            ["license.application_id", "license.id"],
            name="membership_license_deleted_adj_application_id_license_id_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name="membership_license_deleted_adjustment_pkey"
        ),
    )


def downgrade():
    op.drop_table("membership_license_deleted_adjustment")
