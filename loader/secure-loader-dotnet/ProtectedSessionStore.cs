using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RageAuth.SecureLoader;

public sealed class ProtectedSessionStore
{
    private readonly string _path;
    private readonly byte[] _entropy;

    public ProtectedSessionStore(LoaderConfig config)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new LoaderSecurityException("Protected session storage requires Windows DPAPI.");
        }

        var basePath = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var directory = Path.Combine(basePath, "RageAuthSecureLoader");
        Directory.CreateDirectory(directory);

        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(config.ApiKey))).ToLowerInvariant()[..16];
        _path = Path.Combine(directory, $"{key}.session");
        _entropy = SHA256.HashData(Encoding.UTF8.GetBytes($"{config.AuthgateBaseUri}|{config.ApiKey}"));
    }

    public string? TryLoad()
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        try
        {
            var protectedBytes = File.ReadAllBytes(_path);
            var jsonBytes = ProtectedData.Unprotect(protectedBytes, _entropy, DataProtectionScope.CurrentUser);
            var session = JsonSerializer.Deserialize<StoredSession>(jsonBytes);
            CryptographicOperations.ZeroMemory(jsonBytes);
            return string.IsNullOrWhiteSpace(session?.SessionToken) ? null : session.SessionToken;
        }
        catch (CryptographicException)
        {
            Clear();
            return null;
        }
        catch (JsonException)
        {
            Clear();
            return null;
        }
    }

    public void Save(string sessionToken)
    {
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(new StoredSession
        {
            SessionToken = sessionToken,
            SavedAtUtc = DateTimeOffset.UtcNow
        });

        try
        {
            var protectedBytes = ProtectedData.Protect(jsonBytes, _entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(_path, protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    public void Clear()
    {
        if (File.Exists(_path))
        {
            File.Delete(_path);
        }
    }

    private sealed class StoredSession
    {
        public string SessionToken { get; set; } = "";
        public DateTimeOffset SavedAtUtc { get; set; }
    }
}
