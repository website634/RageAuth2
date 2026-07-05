import sqlalchemy as sa
from alembic import op

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "license_type",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=True),
        sa.Column("limited_to_minutes", sa.Integer(), nullable=True),
        sa.Column("is_credentials_license", sa.Boolean(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="license_type_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="license_type_pkey"),
        sa.UniqueConstraint("application_id", "name", name="license_type_application_id_name_key"),
    )

    op.create_table(
        "reseller",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("username", sa.String(length=100), nullable=False),
        sa.Column("password", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("max_keys_total", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["application_id"], ["application.id"], name="reseller_application_id_fkey"),
        sa.PrimaryKeyConstraint("application_id", "id", name="reseller_pkey"),
        sa.UniqueConstraint("application_id", "username", name="reseller_application_id_username_key"),
    )

    op.add_column("license", sa.Column("license_type_id", sa.Uuid(), nullable=True))
    op.add_column("license", sa.Column("reseller_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "license_application_id_license_type_id_fkey",
        "license",
        "license_type",
        ["application_id", "license_type_id"],
        ["application_id", "id"],
    )
    op.create_foreign_key(
        "license_application_id_reseller_id_fkey",
        "license",
        "reseller",
        ["application_id", "reseller_id"],
        ["application_id", "id"],
    )
    op.create_index("license_application_id_reseller_id_idx", "license", ["application_id", "reseller_id"])
    op.create_index("license_application_id_license_type_id_idx", "license", ["application_id", "license_type_id"])


def downgrade():
    op.drop_index("license_application_id_license_type_id_idx", table_name="license")
    op.drop_index("license_application_id_reseller_id_idx", table_name="license")
    op.drop_constraint("license_application_id_reseller_id_fkey", "license", type_="foreignkey")
    op.drop_constraint("license_application_id_license_type_id_fkey", "license", type_="foreignkey")
    op.drop_column("license", "reseller_id")
    op.drop_column("license", "license_type_id")
    op.drop_table("reseller")
    op.drop_table("license_type")
