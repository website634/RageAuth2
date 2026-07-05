# RageAuth Secure Loader

This is a hardened Windows loader for the Authgate Integration API. It blocks the target application unless Authgate returns an authenticated user with an active membership.

It is not possible to make a client-side loader mathematically unhackable. Anything shipped to an attacker can be reverse engineered. This loader reduces practical attack surface by using Authgate request signing, response signing, nonce replay protection, hardware binding, Windows DPAPI session storage, optional TLS certificate pinning, and a fail-closed launch gate.

## Authgate Setup

In the Authgate dashboard for your application:

1. Keep `Enable token auth` on.
2. Keep `Enable request signing` on.
3. Keep `Enable response signing` on.
4. Enable `Use device authentication` if you want device limits enforced.
5. Use HTTPS in production. LAN HTTP is only acceptable for local testing.

Copy these API values from the dashboard `API` page:

- API key
- API secret
- Request signing key
- Response signing key

The signing keys are shown as base64 and can be used directly.

## Configure

Copy `secure-loader.example.json` to `secure-loader.json`. The real `secure-loader.json` is git-ignored because it contains secrets.

Recommended production setup stores secrets outside the file:

```powershell
$env:AUTHGATE_API_SECRET = "sk_..."
$env:AUTHGATE_REQUEST_SIGNING_KEY_B64 = "..."
$env:AUTHGATE_RESPONSE_SIGNING_KEY_B64 = "..."
```

For your current LAN host, use:

```json
{
  "authgateBaseUrl": "http://192.168.4.81:8500/api/integration",
  "allowInsecureTransportForLocalTesting": true
}
```

Do not ship LAN HTTP in production.

## Run

From this folder:

```powershell
..\..\.local-tools\dotnet-sdk\dotnet.exe run -- --config secure-loader.json --no-launch
```

From the repo root:

```powershell
.\.local-tools\dotnet-sdk\dotnet.exe run --project .\loader\secure-loader-dotnet\RageAuth.SecureLoader.csproj -- --config .\loader\secure-loader-dotnet\secure-loader.json --no-launch
```

Useful commands:

```powershell
# Username/password login, validate membership, launch target
.\.local-tools\dotnet-sdk\dotnet.exe run --project .\loader\secure-loader-dotnet\RageAuth.SecureLoader.csproj -- --config .\loader\secure-loader-dotnet\secure-loader.json

# License-code login
.\.local-tools\dotnet-sdk\dotnet.exe run --project .\loader\secure-loader-dotnet\RageAuth.SecureLoader.csproj -- --config .\loader\secure-loader-dotnet\secure-loader.json --license

# Validate a license key from an environment variable and print remaining duration
$env:AUTHGATE_LICENSE_CODE = "YOUR-LICENSE-CODE"
.\.local-tools\dotnet-sdk\dotnet.exe run --project .\loader\secure-loader-dotnet\RageAuth.SecureLoader.csproj -- --config .\loader\secure-loader-dotnet\secure-loader.json --license --license-env AUTHGATE_LICENSE_CODE --no-launch

# Create username/password account, then login
.\.local-tools\dotnet-sdk\dotnet.exe run --project .\loader\secure-loader-dotnet\RageAuth.SecureLoader.csproj -- --config .\loader\secure-loader-dotnet\secure-loader.json --signup

# Clear cached session token
.\.local-tools\dotnet-sdk\dotnet.exe run --project .\loader\secure-loader-dotnet\RageAuth.SecureLoader.csproj -- --config .\loader\secure-loader-dotnet\secure-loader.json --logout
```

For double-click testing, put `secure-loader.json` beside the published `.exe` and set `"waitOnExit": true`. To ask for a license key every time, set `"defaultLoginMode": "license_code"` and `"forceLoginOnStart": true`. The loader also searches the executable folder when `--config` is not provided.

## Publish EXE

```powershell
.\.local-tools\dotnet-sdk\dotnet.exe publish .\loader\secure-loader-dotnet\RageAuth.SecureLoader.csproj -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true /p:PublishTrimmed=false
```

The output executable is under:

`loader\secure-loader-dotnet\bin\Release\net8.0-windows\win-x64\publish\`

## Security Notes

- Request signing protects the server from forged or replayed loader requests.
- Response signing makes the loader reject tampered or spoofed Authgate responses.
- DPAPI protects the cached session token for the current Windows user.
- Hardware IDs are hashed locally before being sent to Authgate.
- Certificate pinning is supported through `pinnedServerCertificateSha256`.
- Do not pass the session token to the child process unless your app absolutely needs it.
- The API secret and signing keys are still client-side secrets if you connect directly to Authgate. For higher assurance, put these secrets behind a small server-side broker that your loader talks to over pinned HTTPS.
