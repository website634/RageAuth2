from typing import Sequence, Union
from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint("ban_application_id_type_identifier_key", "ban", type_="unique")
    op.execute(
        "\n        CREATE UNIQUE INDEX ban_application_id_type_identifier_active_key\n        ON ban (application_id, type, identifier)\n        WHERE is_deleted = false\n        "
    )


def downgrade():
    op.drop_index("ban_application_id_type_identifier_active_key", table_name="ban")
    op.create_unique_constraint(
        "ban_application_id_type_identifier_key",
        "ban",
        ["application_id", "type", "identifier"],
    )
