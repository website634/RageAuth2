# RageAuth v2 Security Boundary

## Enforced Controls

- HTTPS certificate and hostname validation.
- Mandatory TLS SPKI pinning outside exact loopback development.
- No redirects, URL credentials, URL fragments, or non-HTTPS production URLs.
- Ed25519 verification for login challenges, grants, loader status, dashboard
  file manifests, artifact manifests, and user-confirmed maintenance restart
  manifests.
- One-use login challenges with expiration and exact context binding.
- Persisted non-exportable ECDSA P-256 device possession key.
- X25519 plus HKDF for fresh session proof material.
- AES-256-GCM authenticated request and response envelopes.
- HMAC-SHA-256 request proofs with timestamp and one-use nonce.
- Short session lifetime, automatic rotation, revocation, and presence expiry.
- Session binding to application, loader version, machine ID, GPU ID, snapshot,
  and device key.
- One-use artifact tickets bound to the exact session and request context.
- Core membership rechecks at bounded checkpoints during long downloads.
- Chunked encrypted transport with a public callback invoked only after final
  whole-artifact SHA-256 verification and bounded by `max_artifact_bytes`.
- Application-scoped File ID downloads with pre/post membership checks,
  encrypted responses, signed exact metadata, whole-file SHA-256 verification,
  and a separate bounded `max_context_file_bytes` limit.
- Destructive admin operations with an independent Ed25519 approval key,
  timestamp, nonce, exact request binding, and replay rejection.
- Single-host production remote Ed25519 signing through a pinned authenticated
  service so the gateway process does not hold the signing private key.
- Versioned signing-only, non-exportable software CNG device keys, so the
  supported production profile imposes no TPM or virtualization requirement.
- Optional challenge-bound TPM 2.0 or VBS device attestation through a pinned
  verifier for deployments that deliberately select the external-trust profile.
- Redis-backed distributed rate limits in production.
- HMAC-authenticated Redis session, device-binding, challenge, ticket, and
  loader-status records.
- AES-GCM encryption of core session and proof material at rest, with
  record-specific associated data.
- Optional consented device inventory with strict hardware/extended profiles,
  bounded fields, dedicated AES-GCM storage, independently approved reads, and
  no raw values in routine logs or webhooks.
- Disabled-by-default maintenance restart with an exact restart-only schema,
  independent admin approval, one active command, device/session binding,
  local Yes/No confirmation, bounded countdown/expiry, and no forced app
  closure.
- Exact signed token/error schemas, strict UTF-8, bounded display text, and
  rejection of bidi/control-character message spoofing.
- Complete retained audit-chain verification with durable append behavior.
- Production build-time rejection of disconnected or placeholder trust values.

## Non-Guarantees

The SDK cannot prove that its own local branch was not patched. An attacker who
controls the PC can inspect code and memory, invoke legitimate cryptographic
operations from a modified process, or alter the loader after release. Code
obfuscation and anti-debug checks can increase effort but cannot change that
trust boundary.

Therefore:

- The local `login.success` value must never unlock the only copy of valuable
  code or data.
- Final authorization and valuable operations must remain on a trusted server.
- A downloadable payload can eventually be captured after decryption.
- The single-host profile uses software-backed device keys. Non-exportability
  raises the copying barrier but does not defeat an administrator or kernel
  attacker who can invoke the key in place.
- The reported key storage type is telemetry and is never trusted as remote
  attestation.
- TPM/VBS evidence generation, trust roots, revocation, and measured-boot
  policy are external deployment dependencies and are not bundled here.
- First enrollment grants the device key used by the first successful holder of
  a license. Secure license delivery is required.
- Optional device posture, application, network, time, and display values are
  client-reported diagnostics and can be forged by a modified local process.
- A modified client can ignore or falsify a local restart result. The protocol
  prevents an unsigned or substituted command from being accepted by the
  official SDK; it does not make a client-controlled PC remotely enforceable.

## Required Release Controls

1. Keep all server secrets out of the loader and source package.
2. Authenticode-sign the final loader with a protected signing service and pin
   the expected signer certificate during verification.
3. Keep two active TLS pins during certificate/key rotation.
4. Keep the current and next Ed25519 public keys during signing-key rotation.
5. Keep encrypted payloads, signed admin requests, Redis, and upstream request
   signing mandatory in production.
6. Keep Redis private, authenticated, and protected with TLS or an isolated
   host network.
7. Recheck the RageAuth membership immediately before sensitive operations.
8. Treat signature, pin, encryption, replay, and binding failures as terminal.
9. Never log raw licenses, sessions, proof keys, HWID values, or private keys.
10. Run the complete backtest and dependency audit for every release.
11. Keep the V2 core adapter's encrypted alias rotation enabled and verify its
    Redis atomicity, persistence, failover, and recovery before rollout.
12. Ship per-replica audit records to an independently retained append-only
    collector.
13. Keep the V2 Ed25519 private key outside the gateway process in the isolated
    signer service; an HSM-backed signer is an optional stronger trust boundary.
14. Keep independently signed admin approvals mandatory. Enable TPM/VBS
    attestation only when the external verifier is actually provisioned and
    tested; do not make client-supplied storage claims an authorization input.

See `docs/THREAT-MODEL.md` and `docs/PRODUCTION-TRUST-SERVICES.md`.
