import sqlalchemy as sa
from alembic import op

revision = "0049"
down_revision = "0048"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "membership_license_adjustment",
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_membership_license_adjustment_current",
        "membership_license_adjustment",
        ["application_id", "license_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )


def downgrade():
    op.drop_index(
        "ix_membership_license_adjustment_current",
        table_name="membership_license_adjustment",
    )
    op.drop_column("membership_license_adjustment", "revoked_at")
