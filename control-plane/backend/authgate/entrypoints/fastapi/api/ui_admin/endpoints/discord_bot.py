from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text

from authgate.entrypoints.fastapi.api.discord_bot.audit import write_discord_audit
from authgate.entrypoints.fastapi.api.discord_bot.session_store import (
    DiscordBotSessionStore,
)
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork


class ChallengeTokenRequest(BaseModel):
    challenge_token: str = Field(min_length=32, max_length=128)


class DiscordChallengeInfo(BaseModel):
    discord_user_id: str
    guild_id: str
    discord_username: str
    created_at: datetime


class ApprovedDiscordSession(DiscordChallengeInfo):
    expires_at: datetime
    selected_application_id: UUID | None


router = APIRouter()


@router.post("/challenge", response_model=DiscordChallengeInfo)
async def inspect_challenge(
    uow: SqlAlchemyUnitOfWork, data: ChallengeTokenRequest
) -> DiscordChallengeInfo:
    challenge = DiscordBotSessionStore(uow.redis_client).get_challenge(
        data.challenge_token
    )
    if not challenge:
        raise HTTPException(404, "Discord login request expired or was already used")
    return DiscordChallengeInfo(**challenge.__dict__)


@router.post("/approve", response_model=ApprovedDiscordSession)
async def approve_challenge(
    uow: SqlAlchemyUnitOfWork, data: ChallengeTokenRequest
) -> ApprovedDiscordSession:
    store = DiscordBotSessionStore(uow.redis_client)
    challenge = store.consume_challenge(data.challenge_token)
    if not challenge:
        raise HTTPException(404, "Discord login request expired or was already used")

    with uow:
        application_id = uow.session.execute(
            text("SELECT id FROM application ORDER BY created_at DESC LIMIT 1")
        ).scalar_one_or_none()

    session = store.authorize(
        challenge, str(application_id) if application_id else None
    )
    if application_id:
        write_discord_audit(
            uow,
            application_id,
            discord_user_id=challenge.discord_user_id,
            guild_id=challenge.guild_id,
            discord_username=challenge.discord_username,
            interaction_id=None,
            action="discord_bot.login",
            target_type="discord_session",
            target_id=challenge.discord_user_id,
        )

    return ApprovedDiscordSession(
        **challenge.__dict__,
        expires_at=datetime.fromisoformat(session.expires_at),
        selected_application_id=(
            UUID(session.selected_application_id)
            if session.selected_application_id
            else None
        ),
    )
