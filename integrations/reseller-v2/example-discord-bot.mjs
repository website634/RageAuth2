import { Client, GatewayIntentBits, REST, Routes, SlashCommandBuilder } from "discord.js";

import { RageAuthResellerIntegrationClient } from "./rageauth-reseller-integration.mjs";

const required = [
  "DISCORD_BOT_TOKEN",
  "DISCORD_APPLICATION_ID",
  "RAGEAUTH_RESELLER_ENDPOINT_URL",
  "RAGEAUTH_RESELLER_INTEGRATION_ID",
  "RAGEAUTH_RESELLER_REQUEST_PRIVATE_KEY",
  "RAGEAUTH_RESELLER_RESPONSE_PUBLIC_KEY",
];
for (const name of required) {
  if (!process.env[name]) throw new Error(`Missing ${name}`);
}

const rageauth = new RageAuthResellerIntegrationClient({
  endpointUrl: process.env.RAGEAUTH_RESELLER_ENDPOINT_URL,
  integrationId: process.env.RAGEAUTH_RESELLER_INTEGRATION_ID,
  requestPrivateKeyPkcs8B64url:
    process.env.RAGEAUTH_RESELLER_REQUEST_PRIVATE_KEY,
  responsePublicKeySpkiB64url:
    process.env.RAGEAUTH_RESELLER_RESPONSE_PUBLIC_KEY,
});

const commands = [
  new SlashCommandBuilder()
    .setName("generate-key")
    .setDescription("Generate a RageAuth license")
    .addIntegerOption((option) =>
      option
        .setName("minutes")
        .setDescription("License duration in minutes")
        .setRequired(true)
        .setMinValue(1)
        .setMaxValue(5_256_000),
    ),
].map((command) => command.toJSON());

await new REST({ version: "10" })
  .setToken(process.env.DISCORD_BOT_TOKEN)
  .put(Routes.applicationCommands(process.env.DISCORD_APPLICATION_ID), {
    body: commands,
  });

const discord = new Client({ intents: [GatewayIntentBits.Guilds] });
discord.on("interactionCreate", async (interaction) => {
  if (!interaction.isChatInputCommand() || interaction.commandName !== "generate-key") {
    return;
  }
  await interaction.deferReply({ ephemeral: true });
  try {
    const generated = await rageauth.generateLicenses({
      count: 1,
      duration_minutes: interaction.options.getInteger("minutes", true),
      code_pattern: "xxxxxx-xxxxxx-xxxxxx-xxxxxx",
      code_character_set: "lower_alnum",
      note: `Discord:${interaction.user.id}`,
    });
    await interaction.editReply(`License: \`${generated.codes[0]}\``);
  } catch (error) {
    console.error("RageAuth request failed", {
      name: error?.name,
      status: error?.status,
      responseAuthenticated: error?.responseAuthenticated,
    });
    await interaction.editReply("RageAuth could not complete this request.");
  }
});

await discord.login(process.env.DISCORD_BOT_TOKEN);
