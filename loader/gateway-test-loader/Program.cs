using System.Management;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

const string GatewayUrl = "https://api.ragebyte.xyz/loader-gateway";
const string LoaderVersion = "1.0.0";

var options = CliOptions.Parse(args);
if (options.Help)
{
    Console.WriteLine("""
    RageAuth test loader

    Usage:
      loader.exe
      loader.exe --license rage-x-x-x
      loader.exe --no-wait

    This loader talks only to the RageAuth loader gateway.
    It sends license, hardware_id, gpu_hardware_id, and loader_version.
    """);
    return 0;
}

try
{
    using var client = new GatewayClient(GatewayUrl);
    var hardware = HardwareFingerprint.Create();

    Console.WriteLine("RageAuth loader gateway test");
    Console.WriteLine($"Gateway: {GatewayUrl}");
    Console.WriteLine($"Loader version: {LoaderVersion}");
    Console.WriteLine($"HWID: {hardware.HardwareId}");
    Console.WriteLine($"GPU HWID: {hardware.GpuHardwareId}");
    Console.WriteLine();

    var license = options.License;
    if (string.IsNullOrWhiteSpace(license))
    {
        Console.Write("Enter license key: ");
        license = Console.ReadLine()?.Trim() ?? "";
    }

    if (string.IsNullOrWhiteSpace(license))
    {
        throw new InvalidOperationException("License key is required.");
    }

    Console.WriteLine();
    Console.WriteLine(">> authentication");
    var login = await client.LoginAsync(new LoginRequest(
        license,
        hardware.HardwareId,
        hardware.GpuHardwareId,
        LoaderVersion));

    Console.WriteLine("[+] sign-in successful");
    Console.WriteLine($"    gateway session ttl: {login.ExpiresIn} seconds");

    Console.WriteLine();
    Console.WriteLine(">> session check");
    var status = await client.CheckSessionAsync(login.Session, new DeviceRequest(
        hardware.HardwareId,
        hardware.GpuHardwareId,
        LoaderVersion));

    Console.WriteLine("[+] session valid");
    Console.WriteLine($"    user id: {status.UserId}");
    Console.WriteLine($"    expires at: {status.ExpiresAt:u}");

    Console.WriteLine();
    Console.WriteLine(">> protected action");
    var protectedAction = await client.ProtectedActionAsync(login.Session, new DeviceRequest(
        hardware.HardwareId,
        hardware.GpuHardwareId,
        LoaderVersion));

    Console.WriteLine("[+] protected gateway call accepted");
    Console.WriteLine($"    message: {protectedAction.Message}");

    await client.LogoutAsync(login.Session);
    Console.WriteLine();
    Console.WriteLine("[+] logout complete");

    return Finish(0, options);
}
catch (GatewayException ex)
{
    Console.WriteLine("[!] sign-in failed");
    Console.WriteLine($"    HTTP {(int)ex.StatusCode}: {ex.Message}");
    return Finish(1, options);
}
catch (Exception ex)
{
    Console.WriteLine("[!] loader failed");
    Console.WriteLine($"    {ex.Message}");
    return Finish(1, options);
}

static int Finish(int exitCode, CliOptions options)
{
    if (!options.NoWait && Environment.UserInteractive && !Console.IsInputRedirected)
    {
        Console.WriteLine();
        Console.WriteLine("Press any key to close...");
        Console.ReadKey(intercept: true);
    }

    return exitCode;
}

public sealed record CliOptions(string? License, bool NoWait, bool Help)
{
    public static CliOptions Parse(string[] args)
    {
        string? license = null;
        var noWait = false;
        var help = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--license" when i + 1 < args.Length:
                    license = args[++i];
                    break;
                case "--no-wait":
                    noWait = true;
                    break;
                case "--help":
                case "-h":
                    help = true;
                    break;
            }
        }

        return new CliOptions(license, noWait, help);
    }
}

public sealed class GatewayClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly HttpClient _httpClient;

    public GatewayClient(string baseUrl)
    {
        _httpClient = new HttpClient
        {
            BaseAddress = new Uri(baseUrl.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(20)
        };
    }

    public Task<LoginResponse> LoginAsync(LoginRequest request)
    {
        return PostAsync<LoginResponse>("auth/login", request, session: null);
    }

    public Task<SessionResponse> CheckSessionAsync(string session, DeviceRequest request)
    {
        return PostAsync<SessionResponse>("auth/session", request, session);
    }

    public Task<ProtectedActionResponse> ProtectedActionAsync(string session, DeviceRequest request)
    {
        return PostAsync<ProtectedActionResponse>("protected/action", request, session);
    }

    public async Task LogoutAsync(string session)
    {
        _ = await PostAsync<JsonElement>("auth/logout", new { }, session);
    }

    private async Task<T> PostAsync<T>(string path, object body, string? session)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        if (!string.IsNullOrWhiteSpace(session))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session);
        }

        request.Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(body, JsonOptions));
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");

        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        var responseBytes = await response.Content.ReadAsByteArrayAsync();

        if (!response.IsSuccessStatusCode)
        {
            throw new GatewayException(response.StatusCode, ExtractError(responseBytes));
        }

        var parsed = JsonSerializer.Deserialize<T>(responseBytes, JsonOptions);
        return parsed ?? throw new InvalidOperationException("Gateway returned an empty response.");
    }

    private static string ExtractError(byte[] responseBytes)
    {
        if (responseBytes.Length == 0)
        {
            return "Gateway rejected the request.";
        }

        try
        {
            using var doc = JsonDocument.Parse(responseBytes);
            if (doc.RootElement.TryGetProperty("error", out var error))
            {
                return error.GetString() ?? error.ToString();
            }
        }
        catch (JsonException)
        {
            // Fall through to plain UTF-8 response.
        }

        return Encoding.UTF8.GetString(responseBytes);
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }
}

public sealed class GatewayException(HttpStatusCode statusCode, string message) : Exception(message)
{
    public HttpStatusCode StatusCode { get; } = statusCode;
}

public sealed record LoginRequest(
    string License,
    string HardwareId,
    string GpuHardwareId,
    string LoaderVersion);

public sealed record DeviceRequest(
    string HardwareId,
    string GpuHardwareId,
    string LoaderVersion);

public sealed record LoginResponse(
    bool Success,
    string Session,
    int ExpiresIn);

public sealed record SessionResponse(
    bool Success,
    string UserId,
    DateTimeOffset ExpiresAt);

public sealed record ProtectedActionResponse(
    bool Success,
    string Message);

public sealed record HardwareIdentity(string HardwareId, string GpuHardwareId);

public static class HardwareFingerprint
{
    public static HardwareIdentity Create()
    {
        var machineGuid = ReadMachineGuid();
        var sid = WindowsIdentity.GetCurrent()?.User?.Value ?? Environment.UserName;
        var cpu = $"{Environment.MachineName}|{Environment.ProcessorCount}|{Environment.Is64BitOperatingSystem}";
        var gpu = ReadGpuIdentity();

        return new HardwareIdentity(
            "hw_" + Sha256Hex($"rageauth-loader-v1|machine|{machineGuid}|{sid}|{cpu}"),
            "gpu_" + Sha256Hex($"rageauth-loader-v1|gpu|{gpu}"));
    }

    private static string ReadMachineGuid()
    {
        if (OperatingSystem.IsWindows())
        {
            var value = Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography",
                "MachineGuid",
                null);

            if (value is string machineGuid && !string.IsNullOrWhiteSpace(machineGuid))
            {
                return machineGuid;
            }
        }

        return Environment.MachineName;
    }

    private static string ReadGpuIdentity()
    {
        if (!OperatingSystem.IsWindows())
        {
            return "unknown-gpu";
        }

        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT Name,PNPDeviceID,AdapterCompatibility FROM Win32_VideoController");

            var parts = searcher
                .Get()
                .Cast<ManagementObject>()
                .Select(gpu => string.Join("|", new[]
                {
                    gpu["Name"]?.ToString() ?? "",
                    gpu["PNPDeviceID"]?.ToString() ?? "",
                    gpu["AdapterCompatibility"]?.ToString() ?? ""
                }))
                .Where(value => !string.IsNullOrWhiteSpace(value))
                .OrderBy(value => value, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            return parts.Length == 0 ? "unknown-gpu" : string.Join(";", parts);
        }
        catch
        {
            return "unknown-gpu";
        }
    }

    private static string Sha256Hex(string value)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
    }
}
