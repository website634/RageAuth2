import { createServer } from "node:http";
import {
  ChatInputCommandInteraction,
  Client,
  Events,
  GatewayIntentBits,
  MessageFlags,
  REST,
  Routes
} from "discord.js";
import {
  applicationAutocomplete,
  errorEmbed,
  handleCommand,
  rageAuthCommand
} from "./commands.js";
import { config } from "./config.js";
import { RageAuthApiError, RageAuthClient } from "./rageauth-client.js";

const client = new Client({ intents: [GatewayIntentBits.Guilds] });
const api = new RageAuthClient();

function log(level: "info" | "warn" | "error", event: string, details: Record<string, unknown> = {}) {
  const output = JSON.stringify({ timestamp: new Date().toISOString(), level, event, ...details });
  if (level === "error") console.error(output);
  else if (level === "warn") console.warn(output);
  else console.log(output);
}

function hasAllowedRole(interaction: ChatInputCommandInteraction): boolean {
  if (config.adminRoleIds.size === 0) return true;
  const roles = interaction.member?.roles;
  if (Array.isArray(roles)) return roles.some(roleId => config.adminRoleIds.has(roleId));
  if (roles && "cache" in roles) {
    return roles.cache.some(role => config.adminRoleIds.has(role.id));
  }
  return false;
}

async function respondWithError(interaction: ChatInputCommandInteraction, error: unknown) {
  const message = error instanceof RageAuthApiError || error instanceof Error ? error.message : "Unexpected command failure";
  log("warn", "command_failed", {
    command: interaction.options.getSubcommand(false),
    discordUserId: interaction.user.id,
    guildId: interaction.guildId,
    status: error instanceof RageAuthApiError ? error.status : undefined
  });
  const payload = { embeds: [errorEmbed("RageAuth command failed", message)], components: [], files: [] };
  if (interaction.deferred || interaction.replied) await interaction.editReply(payload);
  else await interaction.reply({ ...payload, flags: MessageFlags.Ephemeral });
}

client.on(Events.InteractionCreate, async interaction => {
  if (interaction.isAutocomplete() && interaction.commandName === "rageauth") {
    if (interaction.guildId !== config.guildId) return interaction.respond([]);
    await applicationAutocomplete(interaction, api);
    return;
  }
  if (!interaction.isChatInputCommand() || interaction.commandName !== "rageauth") return;
  if (interaction.guildId !== config.guildId) {
    await interaction.reply({ content: "This bot is not enabled in this Discord server.", flags: MessageFlags.Ephemeral });
    return;
  }
  if (!hasAllowedRole(interaction)) {
    await interaction.reply({ content: "Your Discord role cannot use RageAuth admin commands.", flags: MessageFlags.Ephemeral });
    return;
  }
  try {
    await handleCommand(interaction, api);
  } catch (error) {
    await respondWithError(interaction, error);
  }
});

client.once(Events.ClientReady, readyClient => {
  log("info", "discord_ready", { botUser: readyClient.user.tag, guildId: config.guildId });
});

client.on(Events.Error, error => log("error", "discord_client_error", { message: error.message }));

const healthServer = createServer((request, response) => {
  if (request.url !== "/health") {
    response.writeHead(404).end();
    return;
  }
  const ready = client.isReady();
  response.writeHead(ready ? 200 : 503, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  response.end(JSON.stringify({ status: ready ? "ok" : "starting" }));
});

async function main() {
  const rest = new REST({ version: "10" }).setToken(config.token);
  await rest.put(Routes.applicationGuildCommands(config.applicationId, config.guildId), {
    body: [rageAuthCommand.toJSON()]
  });
  log("info", "commands_registered", { guildId: config.guildId });
  healthServer.listen(config.healthPort, "0.0.0.0");
  await client.login(config.token);
}

async function shutdown(signal: string) {
  log("info", "shutdown", { signal });
  client.destroy();
  healthServer.close();
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("unhandledRejection", error => log("error", "unhandled_rejection", { message: String(error) }));
process.on("uncaughtException", error => {
  log("error", "uncaught_exception", { message: error.message });
  process.exitCode = 1;
});

main().catch(error => {
  log("error", "startup_failed", { message: error instanceof Error ? error.message : String(error) });
  process.exitCode = 1;
  healthServer.close();
});
