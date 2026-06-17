import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "\n        CREATE TYPE storagestatus AS ENUM ('NOT_STORED', 'STORED_PLAIN', 'STORED_ENCRYPTED')\n        "
    )
    op.add_column(
        "file",
        sa.Column(
            "storage_status",
            sa.Enum(
                "NOT_STORED", "STORED_PLAIN", "STORED_ENCRYPTED", name="storagestatus"
            ),
            nullable=True,
        ),
    )
    op.execute(
        "\n        UPDATE file \n        SET storage_status = CASE \n            WHEN processing_status::text = 'STORED_PLAIN' THEN 'STORED_PLAIN'::storagestatus\n            WHEN processing_status::text = 'STORED_ENCRYPTED' THEN 'STORED_ENCRYPTED'::storagestatus\n            ELSE 'NOT_STORED'::storagestatus\n        END\n        "
    )
    op.alter_column("file", "storage_status", nullable=False)
    op.execute(
        "\n        CREATE TYPE processingstatus_new AS ENUM ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED')\n        "
    )
    op.execute(
        "\n        ALTER TABLE file \n        ALTER COLUMN processing_status TYPE processingstatus_new \n        USING CASE \n            WHEN processing_status::text IN ('STORED_PLAIN', 'STORED_ENCRYPTED') THEN 'COMPLETED'::processingstatus_new\n            ELSE processing_status::text::processingstatus_new\n        END\n        "
    )
    op.execute("DROP TYPE processingstatus")
    op.execute("ALTER TYPE processingstatus_new RENAME TO processingstatus")


def downgrade():
    op.execute(
        "\n        CREATE TYPE processingstatus_old AS ENUM ('PENDING', 'PROCESSING', 'STORED_PLAIN', 'STORED_ENCRYPTED', 'FAILED')\n        "
    )
    op.execute(
        "\n        ALTER TABLE file \n        ALTER COLUMN processing_status TYPE processingstatus_old \n        USING CASE \n            WHEN processing_status = 'COMPLETED' AND storage_status = 'STORED_PLAIN' THEN 'STORED_PLAIN'::processingstatus_old\n            WHEN processing_status = 'COMPLETED' AND storage_status = 'STORED_ENCRYPTED' THEN 'STORED_ENCRYPTED'::processingstatus_old\n            ELSE processing_status::text::processingstatus_old\n        END\n        "
    )
    op.execute("DROP TYPE processingstatus")
    op.execute("ALTER TYPE processingstatus_old RENAME TO processingstatus")
    op.drop_column("file", "storage_status")
    op.execute("DROP TYPE storagestatus")
