# RageAuth Discord Bot

The RageAuth Discord bot provides private slash commands for license administration. It runs as an isolated Docker service and communicates with the backend over the private Compose network.

## Discord setup

1. Open the Discord Developer Portal and create an application.
2. On **Bot**, create the bot and reset/copy its token once.
3. Keep **Message Content Intent**, **Server Members Intent**, and **Presence Intent** disabled. The bot only needs the `Guilds` intent.
4. Under **OAuth2 > URL Generator**, select `bot` and `applications.commands`.
5. The bot does not require Administrator or message-management permissions. Invite it to the intended server with no extra permissions.
6. Copy the application ID, server/guild ID, and optional administrator role IDs into `docker/.env`.

Generate separate backend secrets:

```bash
openssl rand -hex 32  # DISCORD_BOT_SERVICE_TOKEN
openssl rand -hex 32  # DISCORD_BOT_SIGNING_KEY
```

Set `COMPOSE_PROFILES=discord` and `DISCORD_BOT_ENABLED=true`, then start the stack:

```bash
cd /opt/authgate/docker
docker compose up -d --build
docker compose ps discord-bot
docker compose logs --tail=100 discord-bot
```

## Login flow

1. An administrator runs `/rageauth login`.
2. The bot returns an ephemeral five-minute approval link.
3. The administrator signs into the normal RageAuth dashboard and approves the displayed Discord identity.
4. The backend creates a one-hour session bound to that Discord user and guild.
5. `/rageauth logout` revokes it immediately.

Admin passwords, refresh tokens, application API secrets, and admin API keys are never submitted through Discord.

## Commands

| Command | Purpose |
| --- | --- |
| `/rageauth login` | Start dashboard authorization |
| `/rageauth status` | Show session and selected application |
| `/rageauth logout` | Revoke the Discord admin session |
| `/rageauth applications` | List applications |
| `/rageauth select` | Select an application |
| `/rageauth generate` | Generate 1-25 unique keys with duration and format options |
| `/rageauth info` | Show license, user, expiry, HWID, GPU HWID, IP, and presence |
| `/rageauth reset-hwid` | Reset devices and associated sessions |
| `/rageauth reset-gpu` | Reset only GPU HWID values |
| `/rageauth add-time` | Add license or membership time |
| `/rageauth remove-time` | Remove license or membership time |
| `/rageauth ban` | Ban a license |
| `/rageauth unban` | Unban a license |
| `/rageauth delete` | Delete a license after explicit confirmation |
| `/rageauth active-users` | List active users and online status |

All command responses are ephemeral. Mutating commands create `discord_bot` entries in RageAuth Audit Logs.

## Security boundaries

- The bot API is blocked by Nginx and has no published Docker port.
- Private requests use the configured public RageAuth host header, so trusted-host checks remain enabled.
- Requests require a bearer service token and HMAC-SHA256 signature.
- The signature covers timestamp, nonce, method, path, and request-body hash.
- Redis rejects replayed nonces and enforces a global request limit.
- Login challenges are random, stored by hash, single-use, and expire after five minutes.
- Admin sessions are bound to Discord user ID and guild ID and expire server-side.
- `DISCORD_ADMIN_ROLE_IDS` can add a Discord-role gate before RageAuth authorization.
- The container runs as a non-root user with a read-only filesystem and all Linux capabilities dropped.
