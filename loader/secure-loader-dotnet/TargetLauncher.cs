using System.Diagnostics;

namespace RageAuth.SecureLoader;

public static class TargetLauncher
{
    public static void Launch(LoaderConfig config, string sessionToken)
    {
        if (string.IsNullOrWhiteSpace(config.TargetExecutable))
        {
            throw new LoaderSecurityException("TargetExecutable is not configured. Use --no-launch to perform only an auth check.");
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = config.TargetExecutable,
            Arguments = config.TargetArguments ?? "",
            UseShellExecute = false,
            WorkingDirectory = string.IsNullOrWhiteSpace(config.WorkingDirectory)
                ? Path.GetDirectoryName(config.TargetExecutable) ?? Environment.CurrentDirectory
                : Environment.ExpandEnvironmentVariables(config.WorkingDirectory)
        };

        if (config.PassSessionTokenToChild)
        {
            startInfo.Environment["RAGEAUTH_SESSION_TOKEN"] = sessionToken;
        }

        var process = Process.Start(startInfo);
        if (process is null)
        {
            throw new LoaderSecurityException("Target process did not start.");
        }
    }
}
