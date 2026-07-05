using RageAuth.SecureLoader;
using Spectre.Console;

CliOptions? options = null;
LoaderConfig? config = null;

try
{
    options = CliOptions.Parse(args);

    if (options.Help)
    {
        AnsiConsole.WriteLine("""
        RageAuth Secure Loader

        Usage:
          RageAuth.SecureLoader --config secure-loader.json [options]

        Options:
          --login              Ignore cached session and prompt for login.
          --license            Login with a license code instead of username/password.
          --signup             Create a username/password account, then login.
          --signup-license     Create/login using a credentials license code.
          --activate-license   Activate a license for an existing username/password user.
          --logout             Clear the protected local session cache.
          --no-launch          Validate auth and membership without launching the target.
          --wait               Keep the console open before exit.
          --no-wait            Never pause before exit.
          --username VALUE     Username for non-interactive login/signup.
          --password-env NAME  Environment variable holding the password.
          --license-env NAME   Environment variable holding the license code.
          --help               Show this help.
        """);
        return Finish(0, options, config);
    }

    config = LoaderConfig.Load(options.ConfigPath);
    config.Validate();

    using var client = new RageAuthClient(config);
    var sessionStore = new ProtectedSessionStore(config);

    if (options.Logout)
    {
        sessionStore.Clear();
        AnsiConsole.MarkupLine("[green]Protected session cache cleared.[/]");
        return Finish(0, options, config);
    }

    var hardwareId = HardwareFingerprint.Create(config.ApiKey, config.HardwareIdSalt);
    var sessionToken = options.ForceLogin || config.ForceLoginOnStart ? null : sessionStore.TryLoad();
    AppContextResponse? context = null;

    if (!string.IsNullOrWhiteSpace(sessionToken))
    {
        try
        {
            context = await client.GetAppContextAsync(sessionToken);
        }
        catch (RageAuthApiException ex) when ((int)ex.StatusCode == 401)
        {
            sessionStore.Clear();
            sessionToken = null;
            AnsiConsole.MarkupLine("[yellow]Cached session expired. Login required.[/]");
        }
    }

    if (context is null)
    {
        sessionToken = await AuthenticateInteractively(client, options, config, hardwareId);
        sessionStore.Save(sessionToken);
        context = await client.GetAppContextAsync(sessionToken);
    }

    if (context.User is null)
    {
        throw new LoaderSecurityException("RageAuth did not return an authenticated user.");
    }

    if (config.RequireActiveMembership && !context.User.Membership.IsActive)
    {
        throw new LoaderSecurityException("Membership is inactive. Target launch blocked.");
    }

    PrintAuthenticatedUser(context);

    if (options.NoLaunch)
    {
        AnsiConsole.MarkupLine("[green]Auth check passed. Launch skipped by --no-launch.[/]");
        return Finish(0, options, config);
    }

    if (string.IsNullOrWhiteSpace(sessionToken))
    {
        throw new LoaderSecurityException("No session token is available after authentication.");
    }

    TargetLauncher.Launch(config, sessionToken);
    return Finish(0, options, config);
}
catch (Exception ex)
{
    AnsiConsole.MarkupLine($"[red]Blocked:[/] {Markup.Escape(ex.Message)}");
    return Finish(1, options, config);
}

static async Task<string> AuthenticateInteractively(
    RageAuthClient client,
    CliOptions options,
    LoaderConfig config,
    string hardwareId)
{
    if (options.SignUp)
    {
        var username = options.Username ?? AnsiConsole.Ask<string>("Choose username:");
        var password = options.GetPasswordOrPrompt("Choose password:");
        await client.SignUpAsync(username, password, hardwareId);
        return await client.LoginWithUsernamePasswordAsync(username, password, hardwareId);
    }

    if (options.SignUpWithLicense)
    {
        var code = options.GetLicenseCodeOrPrompt();
        await client.SignUpWithLicenseCodeAsync(code, hardwareId);
        return await client.LoginWithLicenseCodeAsync(code, hardwareId);
    }

    if (options.ActivateLicense)
    {
        var username = options.Username ?? AnsiConsole.Ask<string>("Username:");
        var password = options.GetPasswordOrPrompt("Password:");
        var code = options.GetLicenseCodeOrPrompt();
        await client.ActivateLicenseAsync(code, username, password);
        return await client.LoginWithUsernamePasswordAsync(username, password, hardwareId);
    }

    if (options.UseLicenseLogin || config.DefaultLoginMode == "license_code")
    {
        var code = options.GetLicenseCodeOrPrompt();
        return await AuthenticateWithLicenseCode(client, config, code, hardwareId);
    }

    var loginUser = options.Username ?? AnsiConsole.Ask<string>("Username:");
    var loginPassword = options.GetPasswordOrPrompt("Password:");
    return await client.LoginWithUsernamePasswordAsync(loginUser, loginPassword, hardwareId);
}

static async Task<string> AuthenticateWithLicenseCode(
    RageAuthClient client,
    LoaderConfig config,
    string code,
    string hardwareId)
{
    try
    {
        return await client.LoginWithLicenseCodeAsync(code, hardwareId);
    }
    catch (RageAuthApiException ex) when (config.CreateLicenseUserOnFirstUse && (int)ex.StatusCode == 401)
    {
        await client.SignUpWithLicenseCodeAsync(code, hardwareId);
        return await client.LoginWithLicenseCodeAsync(code, hardwareId);
    }
}

static void PrintAuthenticatedUser(AppContextResponse context)
{
    var user = context.User!;
    var membership = FormatMembershipDuration(user.Membership);

    AnsiConsole.MarkupLine($"[green]Authenticated:[/] {Markup.Escape(user.Username)}");
    AnsiConsole.MarkupLine($"[green]License duration:[/] {Markup.Escape(membership)}");
    AnsiConsole.MarkupLine($"[green]Application:[/] {Markup.Escape(context.Application.Name)}");
}

static string FormatMembershipDuration(MembershipContext membership)
{
    if (membership.IsLifetime)
    {
        return membership.IsActive ? "lifetime access" : "lifetime flag present but membership is inactive";
    }

    if (membership.ActiveUntil is null)
    {
        return membership.IsActive ? "active, no expiration returned" : "inactive";
    }

    var remaining = membership.ActiveUntil.Value - DateTimeOffset.UtcNow;
    if (remaining <= TimeSpan.Zero)
    {
        return $"expired at {membership.ActiveUntil.Value:u}";
    }

    return $"active for {FormatDuration(remaining)} (expires {membership.ActiveUntil.Value:u})";
}

static string FormatDuration(TimeSpan remaining)
{
    var days = (int)Math.Floor(remaining.TotalDays);
    var hours = remaining.Hours;
    var minutes = remaining.Minutes;

    if (days > 0)
    {
        return $"{days}d {hours}h {minutes}m";
    }

    if (hours > 0)
    {
        return $"{hours}h {minutes}m";
    }

    return $"{Math.Max(1, minutes)}m";
}

int Finish(int exitCode, CliOptions? finishOptions, LoaderConfig? finishConfig)
{
    if (ShouldWait(finishOptions, finishConfig))
    {
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine("[grey]Press any key to close this window...[/]");
        Console.ReadKey(intercept: true);
    }

    return exitCode;
}

bool ShouldWait(CliOptions? finishOptions, LoaderConfig? finishConfig)
{
    if (finishOptions?.NoWait == true)
    {
        return false;
    }

    if (finishOptions?.WaitOnExit == true || finishConfig?.WaitOnExit == true)
    {
        return Environment.UserInteractive && !Console.IsInputRedirected;
    }

    return args.Length == 0
        && Environment.UserInteractive
        && !Console.IsInputRedirected
        && !Console.IsOutputRedirected;
}
