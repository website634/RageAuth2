using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace RageAuth.SecureLoader;

public sealed class AuthgateClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = false
    };

    private readonly HttpClient _httpClient;
    private readonly LoaderConfig _config;
    private readonly SecureHttpSigner _signer;

    public AuthgateClient(LoaderConfig config)
    {
        _config = config;
        _signer = new SecureHttpSigner(config);

        var handler = new SocketsHttpHandler();
        if (!string.IsNullOrWhiteSpace(config.PinnedServerCertificateSha256))
        {
            handler.SslOptions.RemoteCertificateValidationCallback =
                CertificatePinning.CreateValidator(config.PinnedServerCertificateSha256);
        }

        _httpClient = new HttpClient(handler)
        {
            BaseAddress = config.AuthgateBaseUri,
            Timeout = TimeSpan.FromSeconds(20)
        };
    }

    public async Task<string> LoginWithUsernamePasswordAsync(
        string username,
        string password,
        string hardwareId,
        CancellationToken cancellationToken = default)
    {
        var response = await SendAsync<SessionTokenResponse>(
            HttpMethod.Post,
            "auth/login",
            new
            {
                credentials = new { username, password },
                hardware_id = hardwareId
            },
            sessionToken: null,
            cancellationToken);

        return response.SessionToken;
    }

    public async Task<string> LoginWithLicenseCodeAsync(
        string code,
        string hardwareId,
        CancellationToken cancellationToken = default)
    {
        var response = await SendAsync<SessionTokenResponse>(
            HttpMethod.Post,
            "auth/login",
            new
            {
                credentials = new { code },
                hardware_id = hardwareId
            },
            sessionToken: null,
            cancellationToken);

        return response.SessionToken;
    }

    public Task SignUpAsync(
        string username,
        string password,
        string hardwareId,
        CancellationToken cancellationToken = default)
    {
        return SendNoContentAsync(
            HttpMethod.Post,
            "sign_up",
            new
            {
                username,
                password,
                hardware_id = hardwareId
            },
            sessionToken: null,
            cancellationToken);
    }

    public Task SignUpWithLicenseCodeAsync(
        string code,
        string hardwareId,
        CancellationToken cancellationToken = default)
    {
        return SendNoContentAsync(
            HttpMethod.Post,
            "sign_up_with_license_code",
            new
            {
                code,
                hardware_id = hardwareId
            },
            sessionToken: null,
            cancellationToken);
    }

    public Task ActivateLicenseAsync(
        string code,
        string username,
        string password,
        CancellationToken cancellationToken = default)
    {
        return SendNoContentAsync(
            HttpMethod.Post,
            "activate_license",
            new
            {
                code,
                username,
                password
            },
            sessionToken: null,
            cancellationToken);
    }

    public Task<AppContextResponse> GetAppContextAsync(
        string sessionToken,
        CancellationToken cancellationToken = default)
    {
        return SendAsync<AppContextResponse>(
            HttpMethod.Get,
            "app_context",
            payload: null,
            sessionToken,
            cancellationToken);
    }

    private async Task SendNoContentAsync(
        HttpMethod method,
        string relativePath,
        object? payload,
        string? sessionToken,
        CancellationToken cancellationToken)
    {
        _ = await SendAsync<JsonElement>(
            method,
            relativePath,
            payload,
            sessionToken,
            cancellationToken,
            allowEmptyBody: true);
    }

    private async Task<T> SendAsync<T>(
        HttpMethod method,
        string relativePath,
        object? payload,
        string? sessionToken,
        CancellationToken cancellationToken,
        bool allowEmptyBody = false)
    {
        var bodyBytes = payload is null
            ? Array.Empty<byte>()
            : JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);

        using var request = new HttpRequestMessage(method, relativePath);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.TryAddWithoutValidation("x-api-key", _config.ApiKey);
        request.Headers.TryAddWithoutValidation("x-api-secret", _config.ApiSecret);

        if (!string.IsNullOrWhiteSpace(sessionToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", sessionToken);
        }

        if (bodyBytes.Length > 0)
        {
            request.Content = new ByteArrayContent(bodyBytes);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }

        var signatureContext = _signer.Sign(request, bodyBytes, _httpClient.BaseAddress!);

        using var response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);

        var responseBytes = await response.Content.ReadAsByteArrayAsync(cancellationToken);
        _signer.VerifyResponse(response, responseBytes, signatureContext);

        if (!response.IsSuccessStatusCode)
        {
            throw new AuthgateApiException(response.StatusCode, ExtractError(responseBytes));
        }

        if (responseBytes.Length == 0 && allowEmptyBody)
        {
            return default!;
        }

        var result = JsonSerializer.Deserialize<T>(responseBytes, JsonOptions);
        return result ?? throw new LoaderSecurityException("Authgate returned an empty response.");
    }

    private static string ExtractError(byte[] body)
    {
        if (body.Length == 0)
        {
            return "Authgate rejected the request.";
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("detail", out var detail))
            {
                return detail.ValueKind == JsonValueKind.String
                    ? detail.GetString() ?? "Authgate rejected the request."
                    : detail.ToString();
            }
        }
        catch (JsonException)
        {
            // Fall through to UTF-8 body below.
        }

        return Encoding.UTF8.GetString(body);
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }
}

public sealed class AuthgateApiException(HttpStatusCode statusCode, string message)
    : Exception($"Authgate API returned {(int)statusCode}: {message}")
{
    public HttpStatusCode StatusCode { get; } = statusCode;
}
