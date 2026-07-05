namespace RageAuth.SecureLoader;

using Spectre.Console;

public sealed class CliOptions
{
    public string ConfigPath { get; private set; } = "secure-loader.json";
    public bool ForceLogin { get; private set; }
    public bool UseLicenseLogin { get; private set; }
    public bool SignUp { get; private set; }
    public bool SignUpWithLicense { get; private set; }
    public bool ActivateLicense { get; private set; }
    public bool Logout { get; private set; }
    public bool NoLaunch { get; private set; }
    public bool WaitOnExit { get; private set; }
    public bool NoWait { get; private set; }
    public bool Help { get; private set; }
    public string? Username { get; private set; }
    public string? PasswordEnv { get; private set; }
    public string? LicenseCodeEnv { get; private set; }

    public static CliOptions Parse(string[] args)
    {
        var options = new CliOptions();
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--config":
                    if (i + 1 >= args.Length)
                    {
                        throw new ArgumentException("--config requires a path.");
                    }

                    options.ConfigPath = args[++i];
                    break;
                case "--login":
                    options.ForceLogin = true;
                    break;
                case "--license":
                    options.UseLicenseLogin = true;
                    break;
                case "--signup":
                    options.SignUp = true;
                    options.ForceLogin = true;
                    break;
                case "--signup-license":
                    options.SignUpWithLicense = true;
                    options.ForceLogin = true;
                    options.UseLicenseLogin = true;
                    break;
                case "--activate-license":
                    options.ActivateLicense = true;
                    options.ForceLogin = true;
                    break;
                case "--logout":
                    options.Logout = true;
                    break;
                case "--no-launch":
                    options.NoLaunch = true;
                    break;
                case "--wait":
                    options.WaitOnExit = true;
                    break;
                case "--no-wait":
                    options.NoWait = true;
                    break;
                case "--username":
                    options.Username = ReadValue(args, ref i, "--username");
                    break;
                case "--password-env":
                    options.PasswordEnv = ReadValue(args, ref i, "--password-env");
                    break;
                case "--license-env":
                    options.LicenseCodeEnv = ReadValue(args, ref i, "--license-env");
                    break;
                case "--help":
                case "-h":
                case "/?":
                    options.Help = true;
                    break;
                default:
                    throw new ArgumentException($"Unknown option: {args[i]}");
            }
        }

        var accountModes = new[]
        {
            options.SignUp,
            options.SignUpWithLicense,
            options.ActivateLicense
        }.Count(static value => value);

        if (accountModes > 1)
        {
            throw new ArgumentException("Use only one of --signup, --signup-license, or --activate-license.");
        }

        return options;
    }

    public string GetPasswordOrPrompt(string prompt)
    {
        if (!string.IsNullOrWhiteSpace(PasswordEnv))
        {
            return ReadEnvironmentSecret(PasswordEnv, "--password-env");
        }

        return AnsiConsole.Prompt(new TextPrompt<string>(prompt).Secret());
    }

    public string GetLicenseCodeOrPrompt()
    {
        if (!string.IsNullOrWhiteSpace(LicenseCodeEnv))
        {
            return ReadEnvironmentSecret(LicenseCodeEnv, "--license-env");
        }

        return AnsiConsole.Prompt(new TextPrompt<string>("License code:").Secret());
    }

    private static string ReadValue(string[] args, ref int index, string optionName)
    {
        if (index + 1 >= args.Length)
        {
            throw new ArgumentException($"{optionName} requires a value.");
        }

        return args[++index];
    }

    private static string ReadEnvironmentSecret(string envName, string optionName)
    {
        var value = Environment.GetEnvironmentVariable(envName);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"{optionName} references missing environment variable {envName}.");
        }

        return value;
    }
}
