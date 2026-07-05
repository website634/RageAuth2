using System.Text.Json.Serialization;

namespace RageAuth.SecureLoader;

public sealed class SessionTokenResponse
{
    [JsonPropertyName("session_token")]
    public string SessionToken { get; set; } = "";
}

public sealed class AppContextResponse
{
    [JsonPropertyName("application")]
    public ApplicationContext Application { get; set; } = new();

    [JsonPropertyName("user")]
    public UserContext? User { get; set; }

    [JsonPropertyName("server_time")]
    public DateTimeOffset ServerTime { get; set; }
}

public sealed class ApplicationContext
{
    [JsonPropertyName("id")]
    public Guid Id { get; set; }

    [JsonPropertyName("name")]
    public string Name { get; set; } = "";
}

public sealed class UserContext
{
    [JsonPropertyName("id")]
    public Guid Id { get; set; }

    [JsonPropertyName("username")]
    public string Username { get; set; } = "";

    [JsonPropertyName("membership")]
    public MembershipContext Membership { get; set; } = new();
}

public sealed class MembershipContext
{
    [JsonPropertyName("is_active")]
    public bool IsActive { get; set; }

    [JsonPropertyName("is_lifetime")]
    public bool IsLifetime { get; set; }

    [JsonPropertyName("active_until")]
    public DateTimeOffset? ActiveUntil { get; set; }
}
