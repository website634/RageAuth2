import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TYPE processingstatus ADD VALUE 'STORED_ENCRYPTED'")
    op.add_column("file", sa.Column("store_encrypted", sa.Boolean(), nullable=True))
    op.execute(
        sa.text("UPDATE file SET store_encrypted = false WHERE store_encrypted IS NULL")
    )
    op.alter_column("file", "store_encrypted", nullable=False)


def downgrade():
    op.drop_column("file", "store_encrypted")
    op.execute(
        "\n        CREATE TYPE processingstatus_new AS ENUM ('PENDING', 'PROCESSING', 'STORED_PLAIN', 'FAILED')\n    "
    )
    op.execute(
        "\n        ALTER TABLE file \n        ALTER COLUMN processing_status TYPE processingstatus_new \n        USING processing_status::text::processingstatus_new\n    "
    )
    op.execute("DROP TYPE processingstatus")
    op.execute("ALTER TYPE processingstatus_new RENAME TO processingstatus")
