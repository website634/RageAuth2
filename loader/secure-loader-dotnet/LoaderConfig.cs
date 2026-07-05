using System.Text.Json;
using System.Text.Json.Serialization;

namespace RageAuth.SecureLoader;

public sealed class LoaderConfig
{
    [JsonIgnore]
    public Uri AuthgateBaseUri { get; private set; } = null!;

    public string AuthgateBaseUrl { get; set; } = "";
    public string ApiKey { get; set; } = "";
    public string ApiSecret { get; set; } = "";
    public string RequestSigningKeyBase64 { get; set; } = "";
    public string ResponseSigningKeyBase64 { get; set; } = "";
    public string? PinnedServerCertificateSha256 { get; set; }
    public string? HardwareIdSalt { get; set; }
    public bool AllowInsecureTransportForLocalTesting { get; set; }
    public bool RequireActiveMembership { get; set; } = true;
    public bool WaitOnExit { get; set; }
    public bool ForceLoginOnStart { get; set; }
    public bool CreateLicenseUserOnFirstUse { get; set; } = true;
    public string DefaultLoginMode { get; set; } = "username_password";
    public int SignatureWindowSeconds { get; set; } = 120;
    public string? TargetExecutable { get; set; }
    public string? TargetArguments { get; set; }
    public string? WorkingDirectory { get; set; }
    public bool PassSessionTokenToChild { get; set; }

    [JsonIgnore]
    public byte[] RequestSigningKey { get; private set; } = [];

    [JsonIgnore]
    public byte[] ResponseSigningKey { get; private set; } = [];

    public static LoaderConfig Load(string path)
    {
        var resolvedPath = ResolveConfigPath(path);
        if (resolvedPath is null)
        {
            throw new FileNotFoundException(
                $"Config file not found: {path}. Copy secure-loader.example.json to secure-loader.json and fill in your Authgate API values.");
        }

        var json = File.ReadAllText(resolvedPath);
        var config = JsonSerializer.Deserialize<LoaderConfig>(
            json,
            new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true,
                ReadCommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });

        return config ?? throw new LoaderSecurityException("Config file is empty or invalid.");
    }

    private static string? ResolveConfigPath(string path)
    {
        if (Path.IsPathRooted(path))
        {
            return File.Exists(path) ? path : null;
        }

        var candidates = new[]
        {
            Path.GetFullPath(path),
            Path.Combine(AppContext.BaseDirectory, path)
        };

        return candidates.FirstOrDefault(File.Exists);
    }

    public void Validate()
    {
        ApiKey = ResolveSecret(ApiKey, nameof(ApiKey));
        ApiSecret = ResolveSecret(ApiSecret, nameof(ApiSecret));
        RequestSigningKeyBase64 = ResolveSecret(RequestSigningKeyBase64, nameof(RequestSigningKeyBase64));
        ResponseSigningKeyBase64 = ResolveSecret(ResponseSigningKeyBase64, nameof(ResponseSigningKeyBase64));

        if (!Uri.TryCreate(AuthgateBaseUrl, UriKind.Absolute, out var uri))
        {
            throw new LoaderSecurityException("AuthgateBaseUrl must be an absolute URL.");
        }

        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            if (!AllowInsecureTransportForLocalTesting || !IsLocalOrPrivateHost(uri.Host))
            {
                throw new LoaderSecurityException("Refusing non-HTTPS AuthgateBaseUrl. Use HTTPS in production.");
            }
        }

        var normalized = uri.AbsoluteUri.EndsWith("/", StringComparison.Ordinal)
            ? uri.AbsoluteUri
            : uri.AbsoluteUri + "/";
        AuthgateBaseUri = new Uri(normalized, UriKind.Absolute);

        if (!ApiKey.StartsWith("AG", StringComparison.Ordinal) || ApiKey.Length != 32)
        {
            throw new LoaderSecurityException("ApiKey must be the Authgate application API key.");
        }

        if (!ApiSecret.StartsWith("sk_", StringComparison.Ordinal) || ApiSecret.Length != 32)
        {
            throw new LoaderSecurityException("ApiSecret must be the Authgate application API secret.");
        }

        RequestSigningKey = DecodeBase64Key(RequestSigningKeyBase64, nameof(RequestSigningKeyBase64));
        ResponseSigningKey = DecodeBase64Key(ResponseSigningKeyBase64, nameof(ResponseSigningKeyBase64));

        if (SignatureWindowSeconds is < 30 or > 300)
        {
            throw new LoaderSecurityException("SignatureWindowSeconds must be between 30 and 300.");
        }

        if (DefaultLoginMode is not "username_password" and not "license_code")
        {
            throw new LoaderSecurityException("DefaultLoginMode must be username_password or license_code.");
        }

        if (!string.IsNullOrWhiteSpace(TargetExecutable))
        {
            var expanded = Environment.ExpandEnvironmentVariables(TargetExecutable);
            if (!File.Exists(expanded))
            {
                throw new LoaderSecurityException($"Target executable does not exist: {expanded}");
            }

            TargetExecutable = expanded;
        }
    }

    private static string ResolveSecret(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new LoaderSecurityException($"{name} is required.");
        }

        const string envPrefix = "env:";
        if (!value.StartsWith(envPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return value.Trim();
        }

        var envName = value[envPrefix.Length..].Trim();
        var envValue = Environment.GetEnvironmentVariable(envName);
        if (string.IsNullOrWhiteSpace(envValue))
        {
            throw new LoaderSecurityException($"Environment variable {envName} is required for {name}.");
        }

        return envValue.Trim();
    }

    private static byte[] DecodeBase64Key(string value, string name)
    {
        try
        {
            var bytes = Convert.FromBase64String(value);
            if (bytes.Length < 32)
            {
                throw new LoaderSecurityException($"{name} must decode to at least 32 bytes.");
            }

            return bytes;
        }
        catch (FormatException ex)
        {
            throw new LoaderSecurityException($"{name} must be base64.", ex);
        }
    }

    private static bool IsLocalOrPrivateHost(string host)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!System.Net.IPAddress.TryParse(host, out var ip))
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        return System.Net.IPAddress.IsLoopback(ip)
            || bytes[0] == 10
            || bytes[0] == 127
            || bytes[0] == 192 && bytes[1] == 168
            || bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31;
    }
}
