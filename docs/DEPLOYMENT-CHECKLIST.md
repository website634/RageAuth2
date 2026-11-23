# RageAuth v2 Deployment Checklist

Restricted V2 staging is deployed beside V1. Production V2 has not been
deployed. Checked items under **Local RC Evidence** describe this workstation
only. They do not approve a production deployment.

## Architecture

- [ ] Keep the gateway private behind the intended reverse proxy.
- [ ] Block direct public access to the gateway container/port.
- [ ] Use HTTPS with TLS 1.2 or newer.
- [ ] Configure exact `TRUSTED_PROXY_CIDRS`; never trust all sources.
- [ ] Keep Redis private with ACL authentication and TLS or isolated networking.
- [ ] Use Redis persistence/availability appropriate to session revocation.
- [ ] Keep the RageAuth core API on an authenticated private route.
- [ ] Run two V2 core-adapter replicas on the private `v2-core` network with
      no host port and no membership in the V1 application network.
- [ ] Permit gateway-to-adapter traffic only through mTLS, allowlisted client
      certificate fingerprints, request HMAC, and globally one-use nonces.
- [ ] Permit adapter-to-V1 traffic only over CA/hostname-validated HTTPS with
      two controlled SPKI pins and signed allowlisted requests.
- [ ] Mount the reviewed artifact and audit directory on separate durable,
      access-controlled volumes.
- [ ] Run with a read-only root filesystem, dropped Linux capabilities,
      `no-new-privileges`, process/memory limits, and a non-root UID.
- [ ] Restrict gateway egress to the exact core, Redis, monitoring, and DNS
      destinations required by the deployment.

## Required Secrets

Generate independent random values. Do not reuse them:

```text
RAGEAUTH_API_KEY
RAGEAUTH_API_SECRET
RAGEAUTH_REQUEST_SIGNING_KEY
RAGEAUTH_RESPONSE_SIGNING_KEY
BACKEND_SESSION_SECRET
SESSION_ENCRYPTION_KEY
LOADER_GATEWAY_ADMIN_KEY
LOADER_GATEWAY_ADMIN_SIGNING_KEY
V2_SIGNING_SERVICE_SHARED_KEY_B64
V2_ATTESTATION_SHARED_KEY_B64
REMOTE_AUDIT_SHARED_KEY_B64
V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64 (when inventory is enabled)
LOADER_MANIFEST_SIGNING_KEY
TRUSTED_CLIENT_PROXY_SECRET (only when enabled)
LOG_MONITOR_HASH_KEY
LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 (when runtime webhook settings are used)
Redis credentials in every configured Redis URL
Redis CA certificate
Discord webhook URL (when configured)
INTERNAL_SERVICE_CLIENT_CERT_B64 (when mTLS is enabled)
INTERNAL_SERVICE_CLIENT_KEY_B64 (when mTLS is enabled)
INTERNAL_SERVICE_CA_B64 (when mTLS is enabled)
CORE_ADAPTER_INBOUND_API_KEY
CORE_ADAPTER_INBOUND_API_SECRET
CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64
CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64
CORE_ADAPTER_SERVER_CERT_B64
CORE_ADAPTER_SERVER_KEY_B64
CORE_ADAPTER_CLIENT_CA_B64
CORE_ADAPTER_REDIS_URL and CORE_ADAPTER_REDIS_CA_B64
CORE_ADAPTER_SESSION_INDEX_KEY_B64
CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64
CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64
CORE_ADAPTER_UPSTREAM_API_KEY and CORE_ADAPTER_UPSTREAM_API_SECRET
CORE_ADAPTER_UPSTREAM_REQUEST_SIGNING_KEY_B64
```

`SESSION_ENCRYPTION_KEY`, `RAGEAUTH_REQUEST_SIGNING_KEY`,
`RAGEAUTH_RESPONSE_SIGNING_KEY`, and
`LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64` are canonical base64-encoded 32-byte
keys. The V2 signing private key is not permitted in the production gateway.
`LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL` and
`V2_SIGNING_PUBLIC_KEY_B64URL` are public verification keys. The gateway
rejects malformed, placeholder, missing, or reused production values at
startup.

## Application Configuration

- [ ] `RAGEAUTH_APPLICATION_ID` equals `V2_APPLICATION_ID`.
- [ ] API key/secret belong to that same application.
- [ ] `REQUIRE_FILE_BACKED_SECRETS=true`; secret-bearing inline environment
      variables are absent.
- [ ] Current and backup core TLS SPKI pins are distinct and controlled.
- [ ] `ALLOWED_LOADER_VERSIONS` contains only supported signed builds.
- [ ] `REQUIRE_ENCRYPTED_SESSION_PAYLOADS=true`.
- [ ] `REQUIRE_SIGNED_ADMIN_REQUESTS=true`.
- [ ] `REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS=true`.
- [ ] `V2_ENABLED=true` and `LEGACY_PROTOCOL_ENABLED=false`.
- [ ] `V2_SIGNING_PROVIDER=remote`.
- [ ] `V2_DEVICE_ATTESTATION_MODE=required`.
- [ ] `V2_ATTESTATION_VERDICT_VERSION=2`.
- [ ] Pin `V2_ATTESTATION_POLICY_ID` and an approved minimum revision.
- [ ] Set a bounded attestation session age and verify forced re-login behavior.
- [ ] `V2_REJECT_SOFTWARE_DEVICE_KEYS=true`.
- [ ] Hardware inventory is either explicitly disabled or has an approved
      notice, consent version, dedicated encryption key, access policy, and
      retention period.
- [ ] `REDIS_URL` is configured in production.
- [ ] All configured Redis URLs use `rediss://`, authentication, least-privilege
      ACLs, and explicit certificate verification.
- [ ] `V2_ARTIFACT_SHA256` matches the actual reviewed artifact.
- [ ] Gateway-to-adapter request and response signing use distinct keys and
      the adapter certificate is dual-SPKI-pinned by the gateway.
- [ ] Adapter-to-V1 request signing and dual-SPKI pinning are enabled; V1
      credentials are mounted only into the adapter.
- [ ] Adapter session aliases use three distinct 32-byte index, AES-256-GCM,
      and record-HMAC keys in a dedicated TLS Redis ACL identity.
- [ ] Adapter session TTL exceeds the gateway session TTL and the bounded
      superseded-alias recovery TTL covers the maximum retry window.
- [ ] Firmware-anchor enforcement is enabled only after hardware telemetry
      confirms customer compatibility.
- [ ] User-confirmed maintenance restart is disabled unless the deployment has
      an approved support policy and the loader intentionally opts in.

## Signing, Attestation, And Pinning

- [ ] Store the Ed25519 private key in an HSM-backed signing service, not in
      the gateway.
- [ ] Pin and authenticate the remote signer and attestation verifier.
- [ ] Validate TPM 2.0/VBS evidence, nonce, subject key, trust chain, and
      revocation in the verifier.
- [ ] Validate version 2 verdict freshness, evidence digest, policy revision,
      Secure Boot, measured boot, debug state, and code-integrity claims.
- [ ] Keep the independent admin approval private key outside the gateway.
- [ ] Require passkey or equivalent phishing-resistant authentication before
      the approval service signs a destructive action.
- [ ] Compile only Ed25519 public keys into the loader.
- [ ] Compile current and backup TLS SPKI pins.
- [ ] Test Ed25519 and TLS key overlap rotation before release.
- [ ] Authenticode-sign the loader through a protected build/signing service.
- [ ] Verify the expected Authenticode signer, timestamp, PE mitigations,
      artifact digest, and signed provenance before distribution.

Cloudflare or another TLS-terminating proxy can rotate its public key without
your control. Pin only a TLS endpoint/key lifecycle you control, or maintain a
tested two-pin rotation process.

## Redis Migration

This candidate uses authenticated v2 storage envelopes and record-bound
encryption. Existing unsealed gateway sessions are intentionally rejected.
Deploy during a planned re-login window or use a separate Redis namespace. Do
not silently accept legacy unsigned records as fallback.

## Monitoring

- [ ] Alert on replay, signature, TLS-pin, device-key, HWID, GPU, admin, and
      rate-limit failures.
- [ ] Redact licenses, sessions, proofs, raw HWIDs, private keys, and webhooks.
- [ ] Confirm raw hardware inventory never reaches normal logs, Discord,
      analytics, support exports, or caches.
- [ ] If extended telemetry is enabled, publish the exact application,
      adapter/DNS, time, display, and posture fields plus their limitations.
- [ ] Confirm SSIDs, MAC addresses, local IPs, NTP hostnames, install paths,
      process data, files, credentials, and browser data remain excluded.
- [ ] Confirm the build uses a deployment-specific consent notice version and
      the shortest justified inventory retention.
- [ ] Alert on raw-inventory reads and periodically review approval/audit use.
- [ ] Give each gateway replica its own audit file and ship records to an
      append-only remote collector.
- [ ] Require the remote collector in readiness and verify idempotent
      acknowledgement recovery using a stable request ID.
- [ ] Protect audit-file permissions, retention, rotation, and disk capacity.
- [ ] Test alert delivery without placing webhook credentials in source.
- [ ] Monitor Redis availability, latency, memory, and eviction policy.
- [ ] Alert on maintenance restart creation, delivery, acceptance, decline,
      scheduling failure, cancellation, expiry, and invalid transitions.
- [ ] Confirm maintenance messages remain bounded display text and are not
      copied into routine logs or webhooks.

The local audit HMAC detects edits to individual records. It does not by itself
prove that intact records were not deleted or reordered; the remote collector
must provide retention and sequence integrity.

## Validation

### Local RC Evidence

- [x] Run the full gateway suite: 199 tests, 180 pass, 0 fail, 19 skip. The
      opt-in real-Redis process and native-in-Node cases are tracked below;
      native CTest was run separately.
- [x] Build and run the native C++ security suite: 5/5.
- [x] Verify x64, high-entropy ASLR, DEP, CFG, CET, and EH-continuation
      protection on the disconnected-review executable.
- [x] Run `pnpm audit --prod`: no known vulnerabilities.
- [x] Inspect production dependency licenses.
- [x] Build C++ Release with `/W4 /WX /GS /guard:cf /guard:ehcont /sdl`.
- [x] Run MSVC `/analyze`: no project-source diagnostics.
- [x] Run CTest build-config, SDK-config, fingerprint, device-key, and
      hardware-inventory tests: 5/5.
- [ ] Run the isolated real-Redis process test for independently connected
      services, atomic cross-service state, shutdown, restart, and reconnect.
- [x] Run bounded malformed-input and local concurrency regressions.
- [x] Scan source for production secrets and disconnected update mechanisms.
- [x] Reject unsigned, wrong-context, forced-close, generic-command, stale,
      conflicting, and out-of-order maintenance restart requests.
- [x] Exercise timestamped release ordering and prove provenance describes the
      final Authenticode-signed bytes.
- [x] Exercise release failure against an unavailable timestamp endpoint and
      verify no certificate or temporary artifact remains.
- [x] Simulate rolling A/B production deployment, unchanged V1 container
      identities, adapter-before-gateway ordering, exact Nginx failure
      restoration, and V2-only rollback.
- [x] Verify production startup rejects inline secrets, plaintext Redis,
      default Redis ACL users, one-pin trust configurations, missing mTLS,
      missing remote audit, invalid adapter certificate roles, unapproved
      gateway certificates, and unsigned adapter responses.
- [x] Verify 40 concurrent adapter rotations return one replacement, recover
      the same replacement through the old alias, and make no V1 rotation
      request.

### Production And Staging Evidence

- [ ] Test real TLS pins against staging.
- [ ] Test the HSM signer, attestation verifier, mTLS identity, replay cache,
      key rotation, and failover against staging.
- [ ] Run the V2 adapter alias-rotation and close-recovery contract against
      production TLS Redis and the deployed unchanged V1 integration API.
- [ ] Test multiple gateway containers on separate staging hosts.
- [ ] Test Redis primary loss, reconnect, persistence restore, and eviction.
- [ ] Validate durable-audit `datasync()` throughput under expected peak load.
- [ ] Test reboot, GPU driver update, supported laptop/desktop hardware, and
      signed admin recovery.
- [ ] Test user-confirmed restart on supported Windows editions with unsaved
      applications, standard/admin users, denied shutdown privilege, lost
      result acknowledgement, cancellation, and session rotation.
- [ ] Build and scan the final container image and generate an SBOM.
- [ ] Install the MSVC x64 Spectre-mitigated libraries and pass the guarded
      production SDK build.
- [ ] Run sustained load, burst/DDoS, disk-full, Redis-latency, and core-timeout
      tests against staging.
- [ ] Obtain an independent security review before production rollout.

The exact local commands, counts, limits, and tooling gaps are recorded in
`SECURITY-TEST-REPORT.md`.

## Rollout

1. Deploy to staging with synthetic application and licenses.
2. Run compatibility telemetry without enforcing firmware-only policy.
3. Release to a small signed loader cohort.
4. Monitor false HWID/GPU/device-key mismatches and rotation failures.
5. Expand gradually.
6. Roll back by restoring the previous deployment, never by enabling the legacy
   protocol in the same production process.
