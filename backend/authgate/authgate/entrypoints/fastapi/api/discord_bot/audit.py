import json
from uuid import UUID, uuid4

from sqlalchemy import text


def write_discord_audit(
    uow,
    application_id: UUID,
    *,
    discord_user_id: str,
    guild_id: str,
    discord_username: str,
    interaction_id: str | None,
    action: str,
    target_type: str,
    target_id: UUID | str | None,
    metadata: dict | None = None,
) -> None:
    audit_metadata = {
        "guild_id": guild_id,
        "discord_username": discord_username,
        "interaction_id": interaction_id,
        **(metadata or {}),
    }
    with uow:
        uow.session.execute(
            text(
                """
                INSERT INTO audit_log (
                    id, application_id, actor_type, actor_id, action,
                    target_type, target_id, metadata
                )
                VALUES (
                    :id, :application_id, 'discord_bot', :actor_id, :action,
                    :target_type, :target_id, CAST(:metadata AS jsonb)
                )
                """
            ),
            {
                "id": uuid4(),
                "application_id": application_id,
                "actor_id": discord_user_id,
                "action": action,
                "target_type": target_type,
                "target_id": str(target_id) if target_id is not None else None,
                "metadata": json.dumps(audit_metadata),
            },
        )
        uow.commit()
