const SNOWFLAKE = /^[0-9]{15,22}$/;

function required(name: string, minimumLength = 1): string {
  const value = process.env[name]?.trim() ?? "";
  if (value.length < minimumLength) {
    throw new Error(`${name} must be configured and at least ${minimumLength} characters`);
  }
  return value;
}

function snowflake(name: string): string {
  const value = required(name);
  if (!SNOWFLAKE.test(value)) {
    throw new Error(`${name} must be a Discord snowflake ID`);
  }
  return value;
}

function integer(name: string, fallback: number, minimum: number, maximum: number): number {
  const parsed = Number.parseInt(process.env[name] ?? String(fallback), 10);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new Error(`${name} must be between ${minimum} and ${maximum}`);
  }
  return parsed;
}

function url(name: string, fallback: string): string {
  const value = process.env[name]?.trim() || fallback;
  const parsed = new URL(value);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${name} must use http or https`);
  }
  return value.replace(/\/+$/, "");
}

function host(name: string): string {
  const value = required(name);
  if (!/^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/.test(value)) {
    throw new Error(`${name} must be a hostname with an optional port`);
  }
  return value;
}

const roleIds = (process.env.DISCORD_ADMIN_ROLE_IDS ?? "")
  .split(",")
  .map(value => value.trim())
  .filter(Boolean);
if (roleIds.some(value => !SNOWFLAKE.test(value))) {
  throw new Error("DISCORD_ADMIN_ROLE_IDS contains an invalid Discord snowflake ID");
}

export const config = Object.freeze({
  token: required("DISCORD_BOT_TOKEN", 30),
  applicationId: snowflake("DISCORD_APPLICATION_ID"),
  guildId: snowflake("DISCORD_GUILD_ID"),
  adminRoleIds: new Set(roleIds),
  backendUrl: url("RAGEAUTH_DISCORD_BOT_URL", "http://authgate-backend:8000/bot"),
  hostHeader: host("RAGEAUTH_HOST_HEADER"),
  serviceToken: required("DISCORD_BOT_SERVICE_TOKEN", 32),
  signingKey: required("DISCORD_BOT_SIGNING_KEY", 32),
  requestTimeoutMs: integer("DISCORD_BOT_REQUEST_TIMEOUT_MS", 8000, 1000, 30000),
  healthPort: integer("DISCORD_BOT_HEALTH_PORT", 3000, 1024, 65535)
});
