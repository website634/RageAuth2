import secrets
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def _generate_random_string(alphabet, length):
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_admin_api_key():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return "ak_" + _generate_random_string(alphabet, 29)


def upgrade():
    op.add_column(
        "application", sa.Column("admin_api_key", sa.String(32), nullable=True)
    )
    connection = op.get_bind()
    result = connection.execute(
        sa.text("SELECT id FROM application WHERE admin_api_key IS NULL")
    )
    applications = result.fetchall()
    for app in applications:
        admin_key = generate_admin_api_key()
        connection.execute(
            sa.text("UPDATE application SET admin_api_key = :key WHERE id = :app_id"),
            {"key": admin_key, "app_id": app.id},
        )
    op.alter_column("application", "admin_api_key", nullable=False)


def downgrade():
    op.drop_column("application", "admin_api_key")
