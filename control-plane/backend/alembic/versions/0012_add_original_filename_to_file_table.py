import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "file", sa.Column("original_filename", sa.String(length=255), nullable=True)
    )
    op.execute(
        sa.text(
            "UPDATE file SET original_filename = 'Unknown' WHERE original_filename IS NULL"
        )
    )
    op.alter_column("file", "original_filename", nullable=False)


def downgrade():
    op.drop_column("file", "original_filename")
