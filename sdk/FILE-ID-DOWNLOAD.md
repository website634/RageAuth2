# RageAuth V2 File ID Download

This guide covers downloading a file uploaded in the RageAuth V2 dashboard by
its File ID. A File ID is a public, application-scoped UUID such as
`01234567-89ab-4cde-8f01-23456789abcd`. It is not a credential.

The loader needs only the V2 SDK package and its generated public trust
configuration. Never put an Admin API key, API secret, request-signing key,
response-signing private key, database credential, or file-encryption key in a
loader.

## 1. Copy the File ID from RageAuth

1. Sign in to the V2 admin portal.
2. Open the correct application, then open **Files**.
3. Upload or select the file.
4. Copy the UUID shown in the **File ID** column or file detail view.

Use the File ID only with the SDK issued for the same application. A file from
another application is deliberately returned as not found.

## 2. Confirm that the file is available to the session

After a successful license login, fetch the authenticated application context.
The server returns the File IDs available to that application:

```cpp
const auto context = client.fetch_context(hardware);
if (!context.success ||
    context.application_id != RAGEAUTH_V2_APPLICATION_ID) {
    throw std::runtime_error("RageAuth application context mismatch");
}

const std::string file_id =
    "01234567-89ab-4cde-8f01-23456789abcd";

const auto selected = std::find_if(
    context.files.begin(),
    context.files.end(),
    [&file_id](const auto& file) { return file.id == file_id; }
);
if (selected == context.files.end()) {
    throw std::runtime_error("File ID is not available to this application");
}
```

This check gives the loader the server-authorized name, MIME type, and
encryption-at-rest status before it requests the bytes.

## 3. Download and consume verified bytes

Use `download_file_to` when the bytes should be handed directly to application
code:

```cpp
client.download_file_to(
    file_id,
    hardware,
    [](const rageauth_loader_gateway_v2::DownloadedFileMetadata& metadata,
       const unsigned char* data,
       size_t size) {
        if (data == nullptr || size != metadata.size_bytes) {
            throw std::runtime_error("Verified file payload is invalid");
        }

        // Bytes reach this callback only after all V2 verification succeeds.
        consume_verified_file(
            metadata.file_id,
            metadata.name,
            metadata.mime_type,
            metadata.sha256,
            data,
            size
        );
    }
);
```

The callback runs exactly once, after the SDK has verified:

- the encrypted and authenticated V2 session response;
- the Ed25519-signed file manifest;
- the application, session, File ID, name, MIME type, size, and expiry bindings;
- canonical base64url encoding; and
- the SHA-256 digest of the complete downloaded file.

The callback must not call another method on the same `Client`. Copy or consume
the data before the callback returns. Do not log file bytes, session material,
licenses, or signatures.

When owning a temporary in-memory byte vector is more convenient, use:

```cpp
auto file = client.download_file(file_id, hardware);
if (!file.success || file.bytes.size() != file.metadata.size_bytes) {
    throw std::runtime_error("Verified File ID download failed");
}
consume_verified_file(file.bytes.data(), file.bytes.size());
```

`DownloadedFile` is move-only and wipes its byte buffer when destroyed.

## 4. Optional compile-time File ID

The example can receive one known File ID at CMake configure time:

```powershell
cmake -S . -B build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-ra `
  -DVCPKG_OVERLAY_TRIPLETS="$PWD/triplets" `
  -DRAGEAUTH_V2_FILE_ID=01234567-89ab-4cde-8f01-23456789abcd
cmake --build build --config Release --parallel
```

This produces the public `RAGEAUTH_V2_FILE_ID` constant in the generated build
configuration. Leave it empty when the loader selects a File ID dynamically
from `ClientContext::files`. The build rejects malformed, uppercase, nil, and
non-canonical UUIDs.

## Limits and errors

The default File ID download limit is 16 MiB. Set
`Config::max_context_file_bytes` to the smallest valid product limit; V2 rejects
values below 1 KiB or above 64 MiB. Use the separate ticketed artifact flow for
larger product payloads.

Handle `GatewayError` and show `display_message()` to the user. Useful internal
codes include:

| Code | Meaning |
| --- | --- |
| `context_file_not_found` | The UUID is missing or belongs to another application |
| `context_file_too_large` | The file exceeds a client or server limit |
| `context_file_busy` | The bounded download worker is occupied; retry later |
| `context_file_response_invalid` | The authenticated response violated the exact schema |
| `context_file_manifest_binding_invalid` | Signed metadata did not match this session or request |
| `context_file_hash_mismatch` | The complete downloaded bytes failed SHA-256 verification |
| `session_expired` | Enter the same license again to create a fresh session |
| `hwid_mismatch` | The license is bound to a different machine ID |
| `gpu_hwid_mismatch` | The license is bound to a different GPU ID |

Do not retry cryptographic, binding, schema, HWID, GPU, or wrong-application
errors. A short retry is reasonable only for an explicitly retryable service or
`context_file_busy` response.

## Wire endpoint

The SDK calls `POST /v2/protected/files/download`. This is a device-bound V2
session endpoint, not an Admin API. Do not call it with raw HTTP code: the SDK
creates the nonce, timestamp, HMAC proof, session envelope, TLS pin validation,
manifest verification, and response-integrity checks required by the route.

The file-encryption key remains on the RageAuth core. Files encrypted at rest
are decrypted inside trusted server infrastructure and returned only through
the authenticated, encrypted V2 response.
