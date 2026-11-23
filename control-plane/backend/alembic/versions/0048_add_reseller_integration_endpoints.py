import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0048"
down_revision = "0047"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "reseller_integration_endpoint",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("reseller_id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("request_public_key", sa.LargeBinary(length=32), nullable=False),
        sa.Column("request_key_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("response_public_key", sa.LargeBinary(length=32), nullable=False),
        sa.Column("response_private_key_encrypted", sa.Text(), nullable=False),
        sa.Column("response_key_fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "scopes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "allowed_ip_cidrs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "rate_limit_per_minute",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("120"),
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
            "octet_length(request_public_key) = 32",
            name="reseller_integration_request_public_key_length_check",
        ),
        sa.CheckConstraint(
            "char_length(request_key_fingerprint) = 64",
            name="reseller_integration_request_fingerprint_length_check",
        ),
        sa.CheckConstraint(
            "octet_length(response_public_key) = 32",
            name="reseller_integration_response_public_key_length_check",
        ),
        sa.CheckConstraint(
            "char_length(response_key_fingerprint) = 64",
            name="reseller_integration_response_fingerprint_length_check",
        ),
        sa.CheckConstraint(
            "rate_limit_per_minute BETWEEN 1 AND 1200",
            name="reseller_integration_rate_limit_check",
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > created_at",
            name="reseller_integration_expiry_check",
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name="reseller_integration_application_id_fkey",
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "reseller_id"],
            ["reseller.application_id", "reseller.id"],
            name="reseller_integration_reseller_fkey",
        ),
        sa.PrimaryKeyConstraint(
            "application_id",
            "id",
            name="reseller_integration_endpoint_pkey",
        ),
        sa.UniqueConstraint(
            "endpoint_id",
            name="reseller_integration_endpoint_id_key",
        ),
    )
    op.create_index(
        "reseller_integration_active_reseller_key",
        "reseller_integration_endpoint",
        ["application_id", "reseller_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "reseller_integration_application_created_idx",
        "reseller_integration_endpoint",
        ["application_id", "created_at"],
    )


def downgrade():
    op.drop_index(
        "reseller_integration_application_created_idx",
        table_name="reseller_integration_endpoint",
    )
    op.drop_index(
        "reseller_integration_active_reseller_key",
        table_name="reseller_integration_endpoint",
    )
    op.drop_table("reseller_integration_endpoint")
