from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("time_zone", sa.String(length=64), nullable=False),
        sa.Column("date_format", sa.String(length=10), nullable=False),
        sa.Column("time_format", sa.String(length=10), nullable=False),
        sa.Column("is_onboarded", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("admin_pkey")),
    )
    op.create_table(
        "application",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("api_key", sa.String(length=32), nullable=False),
        sa.Column("api_secret", sa.String(length=32), nullable=False),
        sa.Column("allow_anonymous_access", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("application_pkey")),
        sa.UniqueConstraint("api_key", name=op.f("application_api_key_key")),
    )
    op.create_table(
        "user",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("username", sa.String(length=255), nullable=False),
        sa.Column("password", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("user_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name=op.f("user_pkey")),
        sa.UniqueConstraint(
            "application_id", "username", name=op.f("user_application_id_username_key")
        ),
    )
    op.create_table(
        "variable",
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("value", sa.String(length=2000), nullable=False),
        sa.Column("is_public", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("variable_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint("application_id", "name", name=op.f("variable_pkey")),
    )
    op.create_table(
        "license",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("limited_to_minutes", sa.Integer(), nullable=True),
        sa.Column("activated_by_user_id", sa.Uuid(), nullable=True),
        sa.ForeignKeyConstraint(
            ["application_id", "activated_by_user_id"],
            ["user.application_id", "user.id"],
            name=op.f("license_application_id_activated_by_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("license_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name=op.f("license_pkey")),
        sa.UniqueConstraint(
            "application_id", "code", name=op.f("license_application_id_code_key")
        ),
    )
    op.create_table(
        "membership",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name=op.f("membership_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("membership_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "user_id", name=op.f("membership_pkey")
        ),
    )
    op.create_table(
        "membership_extension",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("extends_from", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["membership.application_id", "membership.user_id"],
            name=op.f("membership_extension_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("membership_extension_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "user_id", "id", name=op.f("membership_extension_pkey")
        ),
    )
    op.create_table(
        "membership_license_extension",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("license_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "license_id"],
            ["license.application_id", "license.id"],
            name=op.f("membership_license_extension_application_id_license_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id", "id"],
            [
                "membership_extension.application_id",
                "membership_extension.user_id",
                "membership_extension.id",
            ],
            name=op.f("membership_license_extension_application_id_user_id_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("membership_license_extension_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint(
            "application_id",
            "user_id",
            "id",
            name=op.f("membership_license_extension_pkey"),
        ),
    )


def downgrade():
    op.drop_table("membership_license_extension")
    op.drop_table("membership_extension")
    op.drop_table("membership")
    op.drop_table("license")
    op.drop_table("variable")
    op.drop_table("user")
    op.drop_table("application")
    op.drop_table("admin")
