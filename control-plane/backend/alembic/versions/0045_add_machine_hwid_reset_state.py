import sqlalchemy as sa
from alembic import op

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "device",
        sa.Column("hardware_id_reset_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "device_hardware_id_reset_pending_idx",
        "device",
        ["application_id", "user_id", "hardware_id_reset_at"],
    )


def downgrade():
    op.drop_index("device_hardware_id_reset_pending_idx", table_name="device")
    op.drop_column("device", "hardware_id_reset_at")
