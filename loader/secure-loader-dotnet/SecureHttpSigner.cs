using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace RageAuth.SecureLoader;

public sealed class SecureHttpSigner
{
    private static readonly string[] SignableHeaders =
    [
        "content-type",
        "accept",
        "host",
        "x-api-key",
        "x-api-secret",
        "x-api-username",
        "x-api-password",
        "x-api-license-code",
        "x-hardware-id",
        "authorization"
    ];

    private readonly LoaderConfig _config;

    public SecureHttpSigner(LoaderConfig config)
    {
        _config = config;
    }

    public RequestSignatureContext Sign(
        HttpRequestMessage request,
        byte[] bodyBytes,
        Uri baseUri)
    {
        var fullUri = request.RequestUri?.IsAbsoluteUri == true
            ? request.RequestUri
            : new Uri(baseUri, request.RequestUri ?? new Uri("", UriKind.Relative));

        request.Headers.Host = BuildHostHeader(fullUri);

        var timestampUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var nonce = Base64Url(RandomNumberGenerator.GetBytes(32));
        var canonical = BuildCanonicalRequest(
            request,
            fullUri,
            bodyBytes,
            timestampUnix,
            nonce);

        var signature = SignCanonical(canonical, _config.RequestSigningKey);
        request.Headers.TryAddWithoutValidation("x-signature", signature);
        request.Headers.TryAddWithoutValidation("x-timestamp", timestampUnix.ToString(CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation("x-nonce", nonce);

        return new RequestSignatureContext(signature, timestampUnix, nonce);
    }

    public void VerifyResponse(
        HttpResponseMessage response,
        byte[] bodyBytes,
        RequestSignatureContext requestSignature)
    {
        if (!response.Headers.TryGetValues("x-signature", out var signatureValues)
            || !response.Headers.TryGetValues("x-timestamp", out var timestampValues))
        {
            throw new LoaderSecurityException("Authgate response is missing response-signing headers.");
        }

        var responseSignature = signatureValues.SingleOrDefault()
            ?? throw new LoaderSecurityException("Authgate response has an invalid x-signature header.");
        var timestampText = timestampValues.SingleOrDefault()
            ?? throw new LoaderSecurityException("Authgate response has an invalid x-timestamp header.");

        if (!long.TryParse(timestampText, NumberStyles.None, CultureInfo.InvariantCulture, out var responseTimestamp))
        {
            throw new LoaderSecurityException("Authgate response timestamp is invalid.");
        }

        var skew = Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - responseTimestamp);
        if (skew > _config.SignatureWindowSeconds)
        {
            throw new LoaderSecurityException("Authgate response signature timestamp is outside the allowed window.");
        }

        var canonical = string.Join('\n',
            ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture),
            Sha256Hex(bodyBytes),
            requestSignature.Signature,
            requestSignature.TimestampUnix.ToString(CultureInfo.InvariantCulture),
            requestSignature.Nonce,
            responseTimestamp.ToString(CultureInfo.InvariantCulture));

        var expected = SignCanonical(canonical, _config.ResponseSigningKey);
        if (!FixedTimeEquals(expected, responseSignature))
        {
            throw new LoaderSecurityException("Authgate response signature verification failed.");
        }
    }

    private static string BuildCanonicalRequest(
        HttpRequestMessage request,
        Uri uri,
        byte[] bodyBytes,
        long timestampUnix,
        string nonce)
    {
        return string.Join('\n',
            request.Method.Method.ToUpperInvariant(),
            uri.AbsolutePath,
            CanonicalQuery(uri),
            CanonicalHeaders(request, uri),
            Sha256Hex(bodyBytes),
            timestampUnix.ToString(CultureInfo.InvariantCulture),
            nonce);
    }

    private static string CanonicalHeaders(HttpRequestMessage request, Uri uri)
    {
        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal);

        foreach (var header in request.Headers)
        {
            var key = header.Key.ToLowerInvariant();
            if (SignableHeaders.Contains(key, StringComparer.Ordinal))
            {
                headers[key] = string.Join(",", header.Value);
            }
        }

        if (request.Content is not null)
        {
            foreach (var header in request.Content.Headers)
            {
                var key = header.Key.ToLowerInvariant();
                if (SignableHeaders.Contains(key, StringComparer.Ordinal))
                {
                    headers[key] = string.Join(",", header.Value);
                }
            }
        }

        headers["host"] = BuildHostHeader(uri);

        return string.Join('\n', headers.Select(static pair => $"{pair.Key}:{pair.Value}"));
    }

    private static string CanonicalQuery(Uri uri)
    {
        if (string.IsNullOrWhiteSpace(uri.Query))
        {
            return "";
        }

        return string.Join("&",
            uri.Query.TrimStart('?')
                .Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Select(static part =>
                {
                    var split = part.Split('=', 2);
                    var key = WebUtility.UrlDecode(split[0]) ?? "";
                    var value = split.Length == 2 ? WebUtility.UrlDecode(split[1]) ?? "" : "";
                    return new KeyValuePair<string, string>(key, value);
                })
                .OrderBy(static pair => pair.Key, StringComparer.Ordinal)
                .ThenBy(static pair => pair.Value, StringComparer.Ordinal)
                .Select(static pair => $"{Uri.EscapeDataString(pair.Key)}={Uri.EscapeDataString(pair.Value)}"));
    }

    private static string SignCanonical(string canonical, byte[] key)
    {
        var signature = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(canonical));
        return $"v1,hmac-sha256,{Base64Url(signature)}";
    }

    private static string Sha256Hex(byte[] bytes)
    {
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    private static string BuildHostHeader(Uri uri)
    {
        return uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
    }

    private static string Base64Url(byte[] bytes)
    {
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    private static bool FixedTimeEquals(string expected, string actual)
    {
        var expectedBytes = Encoding.UTF8.GetBytes(expected);
        var actualBytes = Encoding.UTF8.GetBytes(actual);
        return expectedBytes.Length == actualBytes.Length
            && CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
    }
}

public sealed record RequestSignatureContext(string Signature, long TimestampUnix, string Nonce);
