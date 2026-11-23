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

The SDK does not return bytes or call a sink after the signed manifest or
gateway session deadline. On `artifact_delivery_expired`, discard any pending
result, verify that the session is still active, and request new authorization.
