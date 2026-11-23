import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "reseller",
        sa.Column(
            "is_token_only",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.add_column(
        "reseller",
        sa.Column(
            "unlimited_access",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.create_table(
        "reseller_access_token",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("reseller_id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_prefix", sa.String(length=16), nullable=False),
        sa.Column(
            "scopes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint(
            "char_length(token_hash) = 64",
            name="reseller_access_token_hash_length_check",
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > created_at",
            name="reseller_access_token_expiry_check",
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="reseller_access_token_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "reseller_id"],
            ["reseller.application_id", "reseller.id"],
            name="reseller_access_token_reseller_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id",
            "id",
            name="reseller_access_token_pkey",
        ),
        sa.UniqueConstraint(
            "token_hash",
            name="reseller_access_token_token_hash_key",
        ),
    )
    op.create_index(
        "reseller_access_token_active_reseller_key",
        "reseller_access_token",
        ["application_id", "reseller_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "reseller_access_token_application_created_idx",
        "reseller_access_token",
        ["application_id", "created_at"],
    )


def downgrade():
    op.drop_index(
        "reseller_access_token_application_created_idx",
        table_name="reseller_access_token",
    )
    op.drop_index(
        "reseller_access_token_active_reseller_key",
        table_name="reseller_access_token",
    )
    op.drop_table("reseller_access_token")
    op.drop_column("reseller", "unlimited_access")
    op.drop_column("reseller", "is_token_only")
