# RageAuth V2 Protected Download

## Public identifiers

- `application_id` scopes the license, device binding, session, and files.
- `file_id` is a dashboard file UUID returned in `ClientContext::files`.
- `artifact_id` is the signed protected artifact variant selected by the V2
  gateway. The Call of Duty loader currently uses `loader-win64`.

Use `download_file` or `download_file_to` for a dashboard File ID. See
`FILE-ID-DOWNLOAD.md`. Use the ticketed methods below for the separate,
server-selected protected artifact.

There is no separate client-side secret variant ID. The value developers need
for the protected payload is `ArtifactTicket::artifact_id` and the configured
`RAGEAUTH_V2_ARTIFACT_ID` expected value.

## Complete flow

```cpp
const auto hardware =
    rageauth_loader_gateway_v2::HardwareIds::collect(
        RAGEAUTH_V2_APPLICATION_ID
    );
rageauth_loader_gateway_v2::Client client(make_rageauth_config());

const auto login = client.login(license, hardware);
if (!login.success || !login.membership.is_active) {
    throw std::runtime_error("License rejected");
}

const auto descriptor = client.request_artifact(hardware);
if (!descriptor.success ||
    descriptor.artifact_id != RAGEAUTH_V2_ARTIFACT_ID) {
    throw std::runtime_error("Protected variant mismatch");
}

client.download_artifact_to(
    descriptor,
    hardware,
    [](const unsigned char* bytes, size_t size) {
        consume_verified_payload(bytes, size);
    }
);
```

The request creates a short-lived, one-use ticket. Redemption produces a signed
manifest and a session-bound download token. Chunks are encrypted inside the V2
session envelope, ordered, individually hashed, and membership is rechecked
during longer transfers. The SDK withholds bytes from the public callback until
the complete artifact size and SHA-256 match the signed manifest.

Never disable TLS verification or pinning, persist session material, log the
ticket, or place Admin API/application secrets in the loader.
