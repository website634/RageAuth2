from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "application",
        sa.Column("use_device_authentication", sa.Boolean(), nullable=True),
    )
    op.execute("UPDATE application SET use_device_authentication = false")
    op.alter_column(
        "application",
        "use_device_authentication",
        existing_type=sa.Boolean(),
        nullable=False,
    )
    op.add_column(
        "user", sa.Column("allowed_number_of_devices", sa.Integer(), nullable=True)
    )
    op.add_column(
        "user",
        sa.Column(
            "allowed_number_of_simultaneous_sessions", sa.Integer(), nullable=True
        ),
    )
    op.execute('UPDATE "user" SET allowed_number_of_devices = 1')
    op.execute('UPDATE "user" SET allowed_number_of_simultaneous_sessions = 1')
    op.alter_column(
        "user", "allowed_number_of_devices", existing_type=sa.Integer(), nullable=False
    )
    op.alter_column(
        "user",
        "allowed_number_of_simultaneous_sessions",
        existing_type=sa.Integer(),
        nullable=False,
    )
    op.create_table(
        "device",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("hardware_id", sa.String(length=255), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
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
            ["application_id"], ["application.id"], name="device_application_id_fkey"
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name="device_application_id_user_id_fkey",
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name="device_pkey"),
        sa.UniqueConstraint(
            "application_id",
            "user_id",
            "hardware_id",
            name="device_application_id_user_id_hardware_id_key",
        ),
    )


def downgrade():
    op.drop_table("device")
    op.drop_column("user", "allowed_number_of_simultaneous_sessions")
    op.drop_column("user", "allowed_number_of_devices")
    op.drop_column("application", "use_device_authentication")
