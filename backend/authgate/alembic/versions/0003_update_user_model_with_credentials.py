import uuid
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "credentials",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name=op.f("credentials_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("credentials_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint("application_id", "id", name=op.f("credentials_pkey")),
    )
    op.create_table(
        "license_code_credentials",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("license_id", sa.Uuid(), nullable=False),
        sa.Column("license_code", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["credentials.application_id", "credentials.id"],
            name=op.f("license_code_credentials_application_id_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "license_id"],
            ["license.application_id", "license.id"],
            name=op.f("license_code_credentials_application_id_license_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name=op.f("license_code_credentials_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("license_code_credentials_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name=op.f("license_code_credentials_pkey")
        ),
    )
    op.create_table(
        "username_password_credentials",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("username", sa.String(length=255), nullable=False),
        sa.Column("password", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(
            ["application_id", "id"],
            ["credentials.application_id", "credentials.id"],
            name=op.f("username_password_credentials_application_id_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id", "user_id"],
            ["user.application_id", "user.id"],
            name=op.f("username_password_credentials_application_id_user_id_fkey"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["application.id"],
            name=op.f("username_password_credentials_application_id_fkey"),
        ),
        sa.PrimaryKeyConstraint(
            "application_id", "id", name=op.f("username_password_credentials_pkey")
        ),
        sa.UniqueConstraint(
            "application_id",
            "username",
            name=op.f("username_password_credentials_application_id_username_key"),
        ),
    )
    conn = op.get_bind()
    users = conn.execute(
        sa.text('SELECT id, application_id, username, password FROM "user"')
    ).fetchall()
    for user in users:
        user_id, app_id, username, password = user
        credential_id = uuid.uuid4()
        conn.execute(
            sa.text(
                "INSERT INTO credentials (id, user_id, application_id, type) VALUES (:id, :user_id, :app_id, :type)"
            ),
            {
                "id": credential_id,
                "user_id": user_id,
                "app_id": app_id,
                "type": "username_password",
            },
        )
        conn.execute(
            sa.text(
                "INSERT INTO username_password_credentials (id, user_id, application_id, username, password) VALUES (:id, :user_id, :app_id, :username, :password)"
            ),
            {
                "id": credential_id,
                "user_id": user_id,
                "app_id": app_id,
                "username": username,
                "password": password,
            },
        )
    op.drop_constraint("user_application_id_username_key", "user", type_="unique")
    op.drop_column("user", "username")
    op.drop_column("user", "password")


def downgrade():
    op.add_column("user", sa.Column("password", sa.VARCHAR(length=255), nullable=True))
    op.add_column("user", sa.Column("username", sa.VARCHAR(length=255), nullable=True))
    conn = op.get_bind()
    credentials = conn.execute(
        sa.text(
            "\n            SELECT c.user_id, c.application_id, up.username, up.password \n            FROM username_password_credentials up\n            JOIN credentials c ON c.id = up.id AND c.application_id = up.application_id\n        "
        )
    ).fetchall()
    for cred in credentials:
        user_id, app_id, username, password = cred
        conn.execute(
            sa.text(
                'UPDATE "user" SET username = :username, password = :password WHERE id = :user_id AND application_id = :app_id'
            ),
            {
                "username": username,
                "password": password,
                "user_id": user_id,
                "app_id": app_id,
            },
        )
    op.alter_column("user", "username", nullable=False)
    op.alter_column("user", "password", nullable=False)
    op.create_unique_constraint(
        "user_application_id_username_key", "user", ["application_id", "username"]
    )
    op.drop_table("username_password_credentials")
    op.drop_table("license_code_credentials")
    op.drop_table("credentials")
