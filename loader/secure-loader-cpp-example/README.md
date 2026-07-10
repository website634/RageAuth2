# RageAuth Secure Loader C++ Example

This example talks only to the secure loader gateway. It does not contain
RageAuth API keys, API secrets, admin keys, request signing keys, database
secrets, or encryption keys.

Expected flow:

1. User enters a license key.
2. Loader collects HWID and optional GPU HWID.
3. Loader calls `POST /auth/login` on the gateway.
4. Loader keeps the backend session token only in memory.
5. Loader calls protected gateway routes with `Authorization: Bearer <session>`.
6. Logout clears the in-memory token.

The sample uses libcurl and nlohmann/json. Replace the HWID function with your
own stable, privacy-aware hardware fingerprint code.
