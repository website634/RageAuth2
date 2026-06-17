import secrets
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def _generate_random_string(alphabet, length):
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_api_secret():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_"
    return "sk_" + _generate_random_string(alphabet, 29)


def upgrade():
    op.add_column(
        "application", sa.Column("request_signing_key", sa.Text(), nullable=True)
    )
    connection = op.get_bind()
    result = connection.execute(
        sa.text("SELECT id FROM application WHERE request_signing_key IS NULL")
    )
    applications = result.fetchall()
    for app in applications:
        signing_key = generate_api_secret()
        connection.execute(
            sa.text(
                "UPDATE application SET request_signing_key = :key WHERE id = :app_id"
            ),
            {"key": signing_key, "app_id": app.id},
        )
    op.alter_column("application", "request_signing_key", nullable=False)


def downgrade():
    op.drop_column("application", "request_signing_key")
