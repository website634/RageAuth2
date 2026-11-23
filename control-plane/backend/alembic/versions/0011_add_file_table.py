import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "file",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("is_public", sa.Boolean(), nullable=False),
        sa.Column(
            "processing_status",
            sa.Enum(
                "PENDING",
                "PROCESSING",
                "STORED_PLAIN",
                "FAILED",
                name="processingstatus",
            ),
            nullable=False,
        ),
        sa.Column("mime_type", sa.String(length=255), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=True),
        sa.Column("storage_path", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"], ["application.id"], name="file_application_id_fkey"
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name="file_pkey"),
        sa.UniqueConstraint(
            "application_id", "name", name="file_application_id_name_key"
        ),
    )


def downgrade():
    op.drop_table("file")
    processing_status_enum = postgresql.ENUM(name="processingstatus")
    processing_status_enum.drop(op.get_bind())
