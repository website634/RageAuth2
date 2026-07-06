import sqlalchemy as sa
from alembic import op

revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("user", sa.Column("email", sa.String(length=255), nullable=True))
    op.add_column("user", sa.Column("password_reset_token_hash", sa.String(length=64), nullable=True))
    op.add_column("user", sa.Column("password_reset_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "user_application_id_email_active_key",
        "user",
        ["application_id", "email"],
        unique=True,
        postgresql_where=sa.text("email IS NOT NULL AND is_deleted = false"),
    )


def downgrade():
    op.drop_index("user_application_id_email_active_key", table_name="user")
    op.drop_column("user", "password_reset_expires_at")
    op.drop_column("user", "password_reset_token_hash")
    op.drop_column("user", "email")
