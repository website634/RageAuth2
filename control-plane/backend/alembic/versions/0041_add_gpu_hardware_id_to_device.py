"""add gpu hardware id to device

Revision ID: 0041
Revises: 0040
Create Date: 2026-07-07
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0041"
down_revision: Union[str, None] = "0040"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "device",
        sa.Column("gpu_hardware_id", sa.String(length=255), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("device", "gpu_hardware_id")
