import {
  ActionRowBuilder,
  AttachmentBuilder,
  ButtonBuilder,
  ButtonStyle,
  ChatInputCommandInteraction,
  EmbedBuilder,
  MessageFlags,
  SlashCommandBuilder,
  SlashCommandSubcommandBuilder
} from "discord.js";
import {
  ActiveUser,
  ApplicationSummary,
  BotContext,
  LicenseInfo,
  RageAuthClient,
  SessionStatus
} from "./rageauth-client.js";

const BRAND_COLOR = 0xa855f7;

export const rageAuthCommand = new SlashCommandBuilder()
  .setName("rageauth")
  .setDescription("Manage RageAuth")
  .addSubcommand(command => command.setName("login").setDescription("Authorize your Discord account through RageAuth"))
  .addSubcommand(command => command.setName("logout").setDescription("End your Discord admin session"))
  .addSubcommand(command => command.setName("status").setDescription("Show your Discord admin session"))
  .addSubcommand(command => command.setName("applications").setDescription("List RageAuth applications"))
  .addSubcommand(command =>
    command
      .setName("select")
      .setDescription("Select the RageAuth application to manage")
      .addStringOption(option =>
        option
          .setName("application")
          .setDescription("Application")
          .setRequired(true)
          .setAutocomplete(true)
      )
  )
  .addSubcommand(command =>
    command
      .setName("generate")
      .setDescription("Generate unique license keys")
      .addIntegerOption(option =>
        option.setName("amount").setDescription("Number of keys").setMinValue(1).setMaxValue(25).setRequired(true)
      )
      .addIntegerOption(option =>
        option.setName("duration_minutes").setDescription("Duration in minutes; omit for lifetime").setMinValue(1)
      )
      .addStringOption(option => option.setName("prefix").setDescription("Optional key prefix").setMaxLength(32))
      .addStringOption(option => option.setName("pattern").setDescription("Pattern using X placeholders").setMaxLength(64))
      .addStringOption(option =>
        option
          .setName("characters")
          .setDescription("Generated character set")
          .addChoices(
            { name: "Uppercase letters and numbers", value: "upper_alnum" },
            { name: "Lowercase letters and numbers", value: "lower_alnum" },
            { name: "Uppercase letters", value: "letters" },
            { name: "Lowercase letters", value: "lower_letters" },
            { name: "Numbers", value: "numbers" },
            { name: "Hexadecimal", value: "hex" }
          )
      )
      .addStringOption(option => option.setName("note").setDescription("Optional license note").setMaxLength(500))
  )
  .addSubcommand(command => licenseCodeOption(command.setName("info").setDescription("Show license and user information")))
  .addSubcommand(command => licenseCodeOption(command.setName("reset-hwid").setDescription("Reset the license HWID and sessions")))
  .addSubcommand(command => licenseCodeOption(command.setName("reset-gpu").setDescription("Reset only the license GPU HWID")))
  .addSubcommand(command =>
    licenseCodeOption(command.setName("add-time").setDescription("Add time to a license")).addIntegerOption(option =>
      option.setName("minutes").setDescription("Minutes to add").setMinValue(1).setRequired(true)
    )
  )
  .addSubcommand(command =>
    licenseCodeOption(command.setName("remove-time").setDescription("Remove time from a license")).addIntegerOption(option =>
      option.setName("minutes").setDescription("Minutes to remove").setMinValue(1).setRequired(true)
    )
  )
  .addSubcommand(command => licenseCodeOption(command.setName("ban").setDescription("Ban a license")))
  .addSubcommand(command => licenseCodeOption(command.setName("unban").setDescription("Unban a license")))
  .addSubcommand(command =>
    licenseCodeOption(command.setName("delete").setDescription("Delete a license"))
      .addBooleanOption(option =>
        option.setName("confirm").setDescription("Confirm permanent deletion").setRequired(true)
      )
      .addBooleanOption(option =>
        option.setName("revoke_time").setDescription("Revoke time granted by an activated license")
      )
  )
  .addSubcommand(command => command.setName("active-users").setDescription("List active users and online status"));

function licenseCodeOption(command: SlashCommandSubcommandBuilder): SlashCommandSubcommandBuilder {
  return command.addStringOption(option =>
    option.setName("code").setDescription("License key").setMinLength(1).setMaxLength(255).setRequired(true)
  );
}

export function contextFor(interaction: ChatInputCommandInteraction): BotContext {
  if (!interaction.guildId) throw new Error("This command must be used in the configured Discord server");
  return {
    discord_user_id: interaction.user.id,
    guild_id: interaction.guildId,
    discord_username: interaction.user.globalName ?? interaction.user.username,
    interaction_id: interaction.id
  };
}

export async function handleCommand(interaction: ChatInputCommandInteraction, api: RageAuthClient): Promise<void> {
  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  const context = contextFor(interaction);
  const subcommand = interaction.options.getSubcommand();

  switch (subcommand) {
    case "login":
      await login(interaction, api, context);
      return;
    case "logout":
      await api.request<void>("/session/logout", context);
      await interaction.editReply({ embeds: [successEmbed("Session ended", "Your Discord admin session has been revoked.")] });
      return;
    case "status": {
      const status = await api.request<SessionStatus>("/session/status", context);
      await interaction.editReply({ embeds: [sessionEmbed(status)] });
      return;
    }
    case "applications": {
      const applications = await api.request<ApplicationSummary[]>("/applications/list", context);
      await interaction.editReply({ embeds: [applicationsEmbed(applications)] });
      return;
    }
    case "select": {
      const applicationId = interaction.options.getString("application", true);
      const status = await api.request<SessionStatus>("/applications/select", {
        ...context,
        application_id: applicationId
      });
      await interaction.editReply({ embeds: [successEmbed("Application selected", status.selected_application_name ?? applicationId)] });
      return;
    }
    case "generate":
      await generate(interaction, api, context);
      return;
    case "info":
      await showLicense(interaction, api, context, "/licenses/info");
      return;
    case "reset-hwid":
      await showLicense(interaction, api, context, "/licenses/reset-hwid", "HWID reset complete");
      return;
    case "reset-gpu":
      await showLicense(interaction, api, context, "/licenses/reset-gpu", "GPU HWID reset complete");
      return;
    case "add-time":
    case "remove-time": {
      const license = await api.request<LicenseInfo>("/licenses/time", {
        ...context,
        code: interaction.options.getString("code", true),
        minutes: interaction.options.getInteger("minutes", true),
        action: subcommand === "add-time" ? "add" : "remove"
      });
      await interaction.editReply({ embeds: [licenseEmbed(license, subcommand === "add-time" ? "Time added" : "Time removed")] });
      return;
    }
    case "ban":
      await showLicense(interaction, api, context, "/licenses/ban", "License banned");
      return;
    case "unban":
      await showLicense(interaction, api, context, "/licenses/unban", "License unbanned");
      return;
    case "delete": {
      const confirmed = interaction.options.getBoolean("confirm", true);
      if (!confirmed) throw new Error("Deletion was not confirmed");
      const code = interaction.options.getString("code", true);
      await api.request<void>("/licenses/delete", {
        ...context,
        code,
        confirm: true,
        revoke_granted_time: interaction.options.getBoolean("revoke_time") ?? false
      });
      await interaction.editReply({ embeds: [successEmbed("License deleted", `\`${code}\` was deleted.`)] });
      return;
    }
    case "active-users": {
      const users = await api.request<ActiveUser[]>("/users/active", context);
      await interaction.editReply({ embeds: [activeUsersEmbed(users)] });
      return;
    }
    default:
      throw new Error("Unknown RageAuth command");
  }
}

export async function applicationAutocomplete(
  interaction: import("discord.js").AutocompleteInteraction,
  api: RageAuthClient
): Promise<void> {
  if (!interaction.guildId) return interaction.respond([]);
  const context = {
    discord_user_id: interaction.user.id,
    guild_id: interaction.guildId,
    discord_username: interaction.user.globalName ?? interaction.user.username,
    interaction_id: interaction.id
  };
  try {
    const applications = await api.request<ApplicationSummary[]>("/applications/list", context);
    const search = interaction.options.getFocused().toLowerCase();
    await interaction.respond(
      applications
        .filter(application => application.name.toLowerCase().includes(search))
        .slice(0, 25)
        .map(application => ({ name: application.name, value: application.id }))
    );
  } catch {
    await interaction.respond([]);
  }
}

async function login(interaction: ChatInputCommandInteraction, api: RageAuthClient, context: BotContext): Promise<void> {
  const challenge = await api.request<{
    approval_url: string;
    challenge_token: string;
    expires_in_seconds: number;
  }>("/auth/challenge", context);
  const button = new ButtonBuilder().setLabel("Approve in RageAuth").setStyle(ButtonStyle.Link).setURL(challenge.approval_url);
  const row = new ActionRowBuilder<ButtonBuilder>().addComponents(button);
  await interaction.editReply({
    embeds: [
      new EmbedBuilder()
        .setColor(BRAND_COLOR)
        .setTitle("RageAuth approval required")
        .setDescription("Open the private approval page and sign in to RageAuth. This request expires in five minutes.")
        .setFooter({ text: "No password or API key is sent through Discord." })
    ],
    components: [row]
  });

  const attempts = Math.max(1, Math.floor(challenge.expires_in_seconds / 5));
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    await sleep(5000);
    const status = await api.request<SessionStatus>("/auth/challenge/status", {
      ...context,
      challenge_token: challenge.challenge_token
    });
    if (status.authenticated) {
      await interaction.editReply({ embeds: [sessionEmbed(status, "Authorization complete")], components: [] });
      return;
    }
  }
  await interaction.editReply({
    embeds: [errorEmbed("Login request expired", "Run `/rageauth login` to create a new approval request.")],
    components: []
  });
}

async function generate(interaction: ChatInputCommandInteraction, api: RageAuthClient, context: BotContext): Promise<void> {
  const amount = interaction.options.getInteger("amount", true);
  const result = await api.request<{ codes: string[]; duration_minutes: number | null }>("/licenses/generate", {
    ...context,
    amount,
    duration_minutes: interaction.options.getInteger("duration_minutes"),
    is_credentials_license: true,
    prefix: interaction.options.getString("prefix") ?? "",
    pattern: interaction.options.getString("pattern") ?? "XXXX-XXXX-XXXX-XXXX",
    character_set: interaction.options.getString("characters") ?? "upper_alnum",
    note: interaction.options.getString("note")
  });
  const duration = formatMinutes(result.duration_minutes);
  if (result.codes.length === 1) {
    await interaction.editReply({
      embeds: [
        new EmbedBuilder()
          .setColor(BRAND_COLOR)
          .setTitle("License generated")
          .addFields(
            { name: "Key", value: `\`${result.codes[0]}\`` },
            { name: "Duration", value: duration, inline: true }
          )
      ]
    });
    return;
  }
  const attachment = new AttachmentBuilder(Buffer.from(`${result.codes.join("\n")}\n`, "utf8"), {
    name: `rageauth-licenses-${interaction.id}.txt`
  });
  await interaction.editReply({
    embeds: [successEmbed("Licenses generated", `${result.codes.length} unique keys generated. Duration: ${duration}.`)],
    files: [attachment]
  });
}

async function showLicense(
  interaction: ChatInputCommandInteraction,
  api: RageAuthClient,
  context: BotContext,
  path: string,
  title = "License information"
): Promise<void> {
  const license = await api.request<LicenseInfo>(path, {
    ...context,
    code: interaction.options.getString("code", true)
  });
  await interaction.editReply({ embeds: [licenseEmbed(license, title)] });
}

function licenseEmbed(license: LicenseInfo, title: string): EmbedBuilder {
  const status = license.is_banned ? "Banned" : license.user?.is_active === false ? "Expired" : license.activated ? "Activated" : "Unused";
  const embed = new EmbedBuilder()
    .setColor(license.is_banned ? 0xef4444 : BRAND_COLOR)
    .setTitle(title)
    .addFields(
      { name: "Key", value: `\`${license.code}\`` },
      { name: "Status", value: status, inline: true },
      { name: "Plan", value: license.license_type_name ?? formatMinutes(license.duration_minutes), inline: true },
      { name: "Remaining", value: remaining(license), inline: true }
    );
  if (license.user) {
    embed.addFields(
      { name: "User", value: safe(license.user.username), inline: true },
      { name: "Presence", value: license.user.online ? "Online" : "Offline", inline: true },
      { name: "Last seen", value: discordTime(license.user.session_last_seen_at ?? license.user.last_ip_seen_at), inline: true },
      { name: "HWID", value: list(license.hardware_ids) },
      { name: "GPU HWID", value: list(license.gpu_hardware_ids) },
      { name: "IP addresses", value: list(license.user.ip_addresses) }
    );
  }
  if (license.note) embed.addFields({ name: "Note", value: safe(license.note) });
  return embed.setFooter({ text: `License ID ${license.id}` });
}

function sessionEmbed(status: SessionStatus, title = "Discord admin session"): EmbedBuilder {
  if (!status.authenticated) return errorEmbed("Not authorized", "Run `/rageauth login` to authorize this Discord account.");
  return new EmbedBuilder()
    .setColor(BRAND_COLOR)
    .setTitle(title)
    .addFields(
      { name: "Application", value: status.selected_application_name ?? "Not selected", inline: true },
      { name: "Expires", value: discordTime(status.expires_at ?? null), inline: true }
    );
}

function applicationsEmbed(applications: ApplicationSummary[]): EmbedBuilder {
  const description = applications.length
    ? applications.map(application => `${application.selected ? "[selected]" : "[ ]"} ${application.name} - \`${application.id}\``).join("\n")
    : "No RageAuth applications exist.";
  return new EmbedBuilder().setColor(BRAND_COLOR).setTitle("RageAuth applications").setDescription(safe(description));
}

function activeUsersEmbed(users: ActiveUser[]): EmbedBuilder {
  const description = users.length
    ? users
        .slice(0, 25)
        .map(user => `${user.online ? "[online]" : "[offline]"} ${user.username} - ${discordTime(user.last_seen_at)}`)
        .join("\n")
    : "No active users.";
  return new EmbedBuilder().setColor(BRAND_COLOR).setTitle("Active users").setDescription(safe(description));
}

function successEmbed(title: string, description: string): EmbedBuilder {
  return new EmbedBuilder().setColor(BRAND_COLOR).setTitle(title).setDescription(safe(description));
}

export function errorEmbed(title: string, description: string): EmbedBuilder {
  return new EmbedBuilder().setColor(0xef4444).setTitle(title).setDescription(safe(description));
}

function remaining(license: LicenseInfo): string {
  if (license.user?.is_lifetime || (!license.activated && license.duration_minutes === null)) return "Lifetime";
  if (!license.activated) return formatMinutes(license.duration_minutes);
  if (license.remaining_seconds === null) return "Unknown";
  return formatSeconds(license.remaining_seconds);
}

function formatMinutes(minutes: number | null): string {
  if (minutes === null) return "Lifetime";
  return formatSeconds(minutes * 60);
}

function formatSeconds(seconds: number): string {
  if (seconds <= 0) return "Expired";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return [days ? `${days}d` : "", hours ? `${hours}h` : "", minutes || (!days && !hours) ? `${minutes}m` : ""]
    .filter(Boolean)
    .join(" ");
}

function discordTime(value: string | null): string {
  if (!value) return "Never";
  const seconds = Math.floor(new Date(value).getTime() / 1000);
  return Number.isFinite(seconds) ? `<t:${seconds}:R>` : "Unknown";
}

function list(values: string[]): string {
  return values.length ? safe(values.map(value => `\`${value}\``).join("\n")) : "None";
}

function safe(value: string): string {
  return value.length <= 1024 ? value : `${value.slice(0, 1021)}...`;
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, milliseconds));
}
