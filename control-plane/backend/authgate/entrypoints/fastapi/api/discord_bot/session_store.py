from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from authgate import config


@dataclass(frozen=True)
class DiscordChallenge:
    discord_user_id: str
    guild_id: str
    discord_username: str
    created_at: str


@dataclass(frozen=True)
class DiscordAdminSession:
    discord_user_id: str
    guild_id: str
    discord_username: str
    selected_application_id: str | None
    approved_at: str
    expires_at: str


class DiscordBotSessionStore:
    PREFIX = "rageauth:discord-bot:v1"

    def __init__(self, redis_client):
        self.redis = redis_client

    @staticmethod
    def _challenge_key(token: str) -> str:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return f"{DiscordBotSessionStore.PREFIX}:challenge:{digest}"

    @staticmethod
    def _session_key(discord_user_id: str, guild_id: str) -> str:
        return f"{DiscordBotSessionStore.PREFIX}:session:{guild_id}:{discord_user_id}"

    def create_challenge(
        self,
        discord_user_id: str,
        guild_id: str,
        discord_username: str,
    ) -> tuple[str, DiscordChallenge]:
        challenge = DiscordChallenge(
            discord_user_id=discord_user_id,
            guild_id=guild_id,
            discord_username=discord_username,
            created_at=datetime.now(UTC).isoformat(),
        )
        payload = json.dumps(asdict(challenge), separators=(",", ":"))
        for _ in range(3):
            token = secrets.token_urlsafe(32)
            created = self.redis.set(
                self._challenge_key(token),
                payload,
                ex=config.DISCORD_BOT_CHALLENGE_TTL_SECONDS,
                nx=True,
            )
            if created:
                return token, challenge
        raise RuntimeError("Unable to allocate a Discord login challenge")

    def get_challenge(self, token: str) -> DiscordChallenge | None:
        raw = self.redis.get(self._challenge_key(token))
        return self._decode_challenge(raw)

    def consume_challenge(self, token: str) -> DiscordChallenge | None:
        raw = self.redis.getdel(self._challenge_key(token))
        return self._decode_challenge(raw)

    def authorize(
        self,
        challenge: DiscordChallenge,
        selected_application_id: str | None,
    ) -> DiscordAdminSession:
        now = datetime.now(UTC)
        session = DiscordAdminSession(
            discord_user_id=challenge.discord_user_id,
            guild_id=challenge.guild_id,
            discord_username=challenge.discord_username,
            selected_application_id=selected_application_id,
            approved_at=now.isoformat(),
            expires_at=(
                now + timedelta(seconds=config.DISCORD_BOT_SESSION_TTL_SECONDS)
            ).isoformat(),
        )
        self.redis.set(
            self._session_key(challenge.discord_user_id, challenge.guild_id),
            json.dumps(asdict(session), separators=(",", ":")),
            ex=config.DISCORD_BOT_SESSION_TTL_SECONDS,
        )
        return session

    def get_session(
        self, discord_user_id: str, guild_id: str
    ) -> DiscordAdminSession | None:
        raw = self.redis.get(self._session_key(discord_user_id, guild_id))
        if not raw:
            return None
        try:
            data = json.loads(self._decode(raw))
            session = DiscordAdminSession(**data)
            if datetime.fromisoformat(session.expires_at) <= datetime.now(UTC):
                self.revoke(discord_user_id, guild_id)
                return None
            return session
        except (TypeError, ValueError, json.JSONDecodeError):
            self.revoke(discord_user_id, guild_id)
            return None

    def select_application(
        self, discord_user_id: str, guild_id: str, application_id: str
    ) -> DiscordAdminSession | None:
        session = self.get_session(discord_user_id, guild_id)
        if not session:
            return None
        updated = DiscordAdminSession(
            **{
                **asdict(session),
                "selected_application_id": application_id,
            }
        )
        key = self._session_key(discord_user_id, guild_id)
        ttl = self.redis.ttl(key)
        if ttl <= 0:
            return None
        self.redis.set(
            key,
            json.dumps(asdict(updated), separators=(",", ":")),
            ex=ttl,
        )
        return updated

    def revoke(self, discord_user_id: str, guild_id: str) -> bool:
        return bool(self.redis.delete(self._session_key(discord_user_id, guild_id)))

    @staticmethod
    def _decode(raw: bytes | str) -> str:
        return raw.decode("utf-8") if isinstance(raw, bytes) else raw

    @classmethod
    def _decode_challenge(
        cls, raw: bytes | str | None
    ) -> DiscordChallenge | None:
        if not raw:
            return None
        try:
            return DiscordChallenge(**json.loads(cls._decode(raw)))
        except (TypeError, ValueError, json.JSONDecodeError):
            return None
