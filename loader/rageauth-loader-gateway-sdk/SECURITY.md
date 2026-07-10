# RageAuth C++ SDK Security Boundary

## What the SDK protects

- HTTPS certificate and hostname validation is always enabled.
- Optional TLS SPKI pinning can bind releases to an expected server key.
- License login creates a short-lived gateway session.
- Authenticated bodies and successful responses use AES-256-GCM.
- Every authenticated request uses a timestamp, one-time nonce, and HMAC proof.
- Sessions are bound to machine HWID, GPU HWID, and loader version.
- Session/proof material remains private to `Client` and is cleared on rotation,
  logout, permanent rejection, and destruction.
- Managed heartbeats provide server-authoritative online/offline presence.

## What the SDK cannot guarantee

A loader running on a user's computer can be inspected and patched by that
user. No native SDK can make client-side authorization or embedded material
unextractable. Keep valuable operations and final authorization on the gateway
or another server endpoint, and call `protected_action()` immediately before
granting access to them.

Machine and GPU identifiers are binding signals, not cryptographic identities.
They can change after hardware or operating-system changes and can be spoofed by
a sufficiently privileged attacker. Keep rate limits, anomaly detection,
revocation, session rotation, and server-side authorization enabled.

## Release requirements

1. Build in `Release` mode with official libcurl and nlohmann/json packages.
2. Keep `require_encrypted_responses`, automatic rotation, and heartbeats enabled.
3. Never place admin/API/database/encryption secrets in source or the loader.
4. Never log license keys, session/proof values, or raw HWID/GPU identifiers.
5. Authenticode-sign the final executable and protect the signing key outside the build tree.
6. If TLS pinning is enabled, ship at least one backup pin and test key rotation before release.
7. Keep the HWID algorithms stable after release; reset bindings intentionally when they change.
8. Treat `loader_update_required`, invalid signatures, and encryption downgrade errors as fail-closed.
9. Recheck session authorization immediately before sensitive server-side actions.
10. Run dependency and malware scans on every release artifact.

## Manifest signature limitation

The v1 loader-status manifest option uses HMAC-SHA-256. A key embedded in a
desktop binary can eventually be recovered and used to forge HMAC signatures,
so this is defense in depth rather than publisher-grade authenticity. Do not
reuse any backend secret for it. HTTPS/TLS pinning and Authenticode signing are
the production controls for this release; a future protocol should use an
asymmetric signature whose private key never leaves the server.
