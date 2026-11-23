import sqlalchemy as sa
from alembic import op

revision = "0047"
down_revision = "0046"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "license",
        sa.Column("frozen_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "license_application_id_frozen_at_idx",
        "license",
        ["application_id", "frozen_at"],
    )

    # Preserve the existing active-license freezes as the authoritative
    # license-level state when upgrading a running installation.
    op.execute("""
        UPDATE license l
        SET frozen_at = m.frozen_at
        FROM membership_license_adjustment mla
        JOIN membership m
          ON m.application_id = mla.application_id
         AND m.id = mla.membership_id
        WHERE l.application_id = mla.application_id
          AND l.id = mla.license_id
          AND m.frozen_at IS NOT NULL
          AND m.frozen_by_license_id = l.id
          AND l.frozen_at IS NULL
        """)


def downgrade():
    op.drop_index("license_application_id_frozen_at_idx", table_name="license")
    op.drop_column("license", "frozen_at")
