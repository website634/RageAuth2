using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RageAuth.SecureLoader;

public static class CertificatePinning
{
    public static RemoteCertificateValidationCallback CreateValidator(string expectedSha256)
    {
        var normalizedExpected = NormalizeHex(expectedSha256);
        var expectedBytes = Convert.FromHexString(normalizedExpected);

        return (_, certificate, _, sslPolicyErrors) =>
        {
            if (sslPolicyErrors != SslPolicyErrors.None || certificate is null)
            {
                return false;
            }

            using var cert = new X509Certificate2(certificate);
            var actualBytes = SHA256.HashData(cert.RawData);
            return CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
        };
    }

    private static string NormalizeHex(string value)
    {
        var normalized = value.Replace(":", "", StringComparison.Ordinal).Trim().ToUpperInvariant();
        if (normalized.Length != 64)
        {
            throw new LoaderSecurityException("Pinned server certificate SHA-256 must be 64 hex characters.");
        }

        _ = Convert.FromHexString(normalized);
        return normalized;
    }
}
