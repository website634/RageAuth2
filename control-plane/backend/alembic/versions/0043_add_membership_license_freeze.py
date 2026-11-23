import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "membership",
        sa.Column("frozen_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "membership",
        sa.Column("frozen_by_license_id", sa.Uuid(), nullable=True),
    )
    op.add_column(
        "membership",
        sa.Column("session_invalid_before", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "ck_membership_freeze_state_complete",
        "membership",
        "(frozen_at IS NULL AND frozen_by_license_id IS NULL) OR "
        "(frozen_at IS NOT NULL AND frozen_by_license_id IS NOT NULL)",
    )
    op.create_foreign_key(
        "membership_frozen_by_license_fkey",
        "membership",
        "license",
        ["application_id", "frozen_by_license_id"],
        ["application_id", "id"],
    )
    op.create_index(
        "membership_frozen_by_license_idx",
        "membership",
        ["application_id", "frozen_by_license_id"],
    )


def downgrade():
    op.drop_index("membership_frozen_by_license_idx", table_name="membership")
    op.drop_constraint(
        "membership_frozen_by_license_fkey",
        "membership",
        type_="foreignkey",
    )
    op.drop_constraint(
        "ck_membership_freeze_state_complete",
        "membership",
        type_="check",
    )
    op.drop_column("membership", "frozen_by_license_id")
    op.drop_column("membership", "frozen_at")
    op.drop_column("membership", "session_invalid_before")
