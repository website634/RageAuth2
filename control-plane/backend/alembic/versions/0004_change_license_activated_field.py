from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("license", sa.Column("activated", sa.Boolean(), nullable=True))
    conn = op.get_bind()
    conn.execute(
        sa.text("UPDATE license SET activated = (activated_by_user_id IS NOT NULL)")
    )
    op.alter_column("license", "activated", nullable=False)
    op.drop_constraint(
        "license_application_id_activated_by_user_id_fkey",
        "license",
        type_="foreignkey",
    )
    op.drop_column("license", "activated_by_user_id")


def downgrade():
    op.add_column(
        "license", sa.Column("activated_by_user_id", sa.Uuid(), nullable=True)
    )
    conn = op.get_bind()
    conn.execute(
        sa.text(
            "\n            UPDATE license \n            SET activated_by_user_id = m.user_id\n            FROM membership_license_extension mle\n            JOIN membership m ON mle.membership_id = m.id AND mle.application_id = m.application_id\n            WHERE license.id = mle.license_id \n            AND license.application_id = mle.application_id\n            AND license.activated = true\n            "
        )
    )
    op.create_foreign_key(
        "license_application_id_activated_by_user_id_fkey",
        "license",
        "user",
        ["application_id", "activated_by_user_id"],
        ["application_id", "id"],
    )
    op.drop_column("license", "activated")
