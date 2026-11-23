# RageAuth v2 Security Test Report

## Release Status

Evidence date: 2026-07-31

Review target:

```text
C:\Users\russo\Documents\RageAuth\hardening-v2
```

This is a production release candidate with a separate restricted V2 staging
deployment. No V1 backend, official V1 SDK, database, DNS record, production
secret, or customer session was changed during this review.

The source passes the local security and interoperability gates documented
below. It is suitable for the next staging phase, but it is not
production-approved until every unchecked item in `DEPLOYMENT-CHECKLIST.md` is
completed on the real stack.

## Tested Security Properties

- Forged Ed25519 responses and signed-payload field tampering
- Wrong application, loader, machine, GPU, snapshot, and device key
- Low-order/all-zero X25519 keys and malformed Ed25519 trust values
- Missing, stale, incorrect, and replayed session proofs
- AES-GCM tampering, ciphertext swapping, and plaintext downgrade
- One-use and expired login challenges
- Copied licenses and copied HWID strings without the enrolled possession key
- Concurrent first enrollment and cross-replica device locks
- Session rotation replay, concurrency, response recovery, and lock ownership
- Signed admin key, timestamp, signature, nonce, and replay failures
- Independent Ed25519 approval, action binding, freshness, and replay failures
- Pinned, authenticated remote signing and forged signer responses
- Required TPM/VBS attestation, missing evidence, software-key claims, and
  verifier verdict substitution, stale verdicts, and policy-revision rollback
- Consented hardware/extended-inventory encryption, schema and aggregate-value
  bounds, admin authorization, independent approval, access auditing,
  deletion, and raw application/DNS/serial log redaction
- Native Windows posture collection for TPM 2.0, Secure Boot, measured-boot
  log presence, code integrity, test/debug state, HVCI, vulnerable-driver
  blocklist state, and IOMMU capability
- Bounded 512-application C++/Node encrypted interoperability and oversized
  item-count/value-budget rejection
- Device reset revocation and controlled re-enrollment
- Fabricated, stolen, replayed, wrong-context, and concurrent artifact tickets
- Cross-replica ticket redemption and chunk-progress commits
- Forwarded-IP spoofing from untrusted peers
- Trusted-client spoofing without proxy attestation
- Empty, malformed, reused, and placeholder production configuration
- Strict JSON and UTF-8 parsing, exact signed-error schemas, and display-text
  control-character rejection
- Deterministic malformed-request corpus with controlled 4xx responses
- Redis record field tampering, type substitution, and encrypted-value swapping
- Redis shutdown, reconnect, and independently connected service instances
- Durable audit-chain edits, truncation, reordering, and crash-window recovery
- HWID/GPU ordering, benign metadata changes, and simulated replacement
- Persisted CNG device-key reopen, signing, and tampered challenge
- Native C++ SDK and Node gateway interoperability
- Signed loader update acceptance and message-spoof rejection
- User-confirmed maintenance restart capability gating, exact signed manifest
  binding, dual-control creation, one-active-command enforcement, safe
  decline, cancellation, accepted/failed transitions, and no redelivery
- Compiled C++ rejection of a correctly signed malicious restart manifest that
  requests forced application closure
- TLS URL, hostname, redirect, primary/backup pin, and build-configuration
  misuse
- Core TLS hostname and dual-SPKI verification
- V2 core-adapter mutual TLS, gateway-certificate allowlisting, exact request
  and response signatures, globally one-use nonces, and V1 route/schema
  allowlists
- Encrypted adapter-session records, record-MAC tampering, 40-way concurrent
  alias rotation, lost-response recovery, and final-alias close semantics
- File-backed secret ambiguity, symlink, multiline, relative-path, and
  permission failures
- Remote audit integrity, mTLS/SPKI authentication, retry, and lost-
  acknowledgement idempotency
- Authenticode-before-provenance ordering and timestamp-service failure cleanup
- Side-by-side rolling deployment, unchanged V1 identities, Nginx failure
  restoration, and V2-only rollback
- Bounded local request concurrency and post-test readiness

## Final Local Results

```text
Gateway TypeScript build: pass
Gateway full Node suite: 199 tests, 180 pass, 0 fail, 19 skip
C++ disconnected-review Release build: pass
C++ CTest suite: 5/5 pass
PE verification: x64, high-entropy ASLR, DEP, CFG, CET, EH-continuation guard
MSVC hardening: /W4 /WX /GS /guard:cf /guard:ehcont /sdl
MSVC /analyze: pass, no project-source diagnostics
Real Redis integration: not rerun; no disposable redis-server on this PC
pnpm production audit: no known vulnerabilities
Production dependency licenses: MIT, Apache-2.0, ISC, or BSD-3-Clause
Source secret scan: no production credential, private key, or real webhook;
test-only HTTPS fixtures are isolated under gateway tests
Disconnected review configuration: no network request and fails closed
Production build placeholders: rejected before compilation
Production Spectre build: intentionally blocked until the MSVC Spectre runtime
is installed
Release pipeline ordering: pass with timestamped Authenticode test bytes
Release timestamp outage: fail closed with complete cleanup
Production deployment simulation: pass, including V1 identity preservation
Public V1/V2 health checks: 5/5 HTTP 200
```

The 19 skipped Node cases are the separately managed real-Redis process test
and compiled C++ interoperability cases whose opt-in executable environment was
not enabled for that invocation. The native binaries were validated separately
through the complete 5/5 CTest suite. Redis record sealing, reconnect, timeout,
recovery, shutdown, atomic lock, nonce, rate-limit, adapter-session atomicity,
and lifecycle behavior remain covered by enabled deterministic tests; a real
TLS Redis process remains a staging gate.

The bounded local robustness cases included:

```text
256 deterministic malformed requests at concurrency 24
300 signed loader-status requests at concurrency 30
```

These are regression tests, not production capacity measurements.

## Real Redis Test Scope

The optional real-Redis integration test is designed to use separately
connected service instances to exercise replica-like shared state:

- Session visibility across independently connected services
- Globally one-use session nonces
- Shared atomic rate-limit counters
- Ticket issue on one service and inspect/redeem on another
- Concurrent ticket redemption and chunk commit
- Rotation lock acquire/reject/release across services
- Intentional Redis shutdown followed by restart and reconnect

It was not run in this final workstation pass. Even when it passes locally, it
does not replace production tests for TLS/ACLs, primary failover, persistence
restore, eviction, latency, or multi-host network partitions.

## Findings Fixed During Review

- GPU identity ignores driver revision and display labels when stronger stable
  PCI evidence exists.
- Device proof uses a persisted non-exportable P-256 Windows CNG key.
- CNG provider-specific P-256 metadata is validated.
- Challenges, grants, loader status, errors, and artifact manifests have strict
  signed schemas and bounded lifetimes.
- Signed display text rejects invalid UTF-8, bidi overrides, line separators,
  control characters, and oversized content.
- Session proof uses X25519/HKDF and rotates with the gateway/core session.
- Artifact tickets require the exact authenticated session and request context.
- Forwarded IP is accepted only through exact configured trusted proxies.
- Trusted-client headers require a backend-only proxy attestation secret.
- Admin API and signing keys are distinct; empty or reused keys fail closed.
- Destructive administration requires a separately held Ed25519 approval key,
  with the approved method, path, body, and primary request bound into one
  atomically consumed signature.
- The production gateway cannot hold the V2 signing private key. A pinned,
  authenticated HTTPS signing service returns signatures that the gateway
  verifies before use.
- TPM 2.0/VBS device-key evidence is challenge-bound and delegated to a pinned,
  authenticated verifier. Production rejects missing evidence and software
  device keys.
- Version 2 verifier verdicts bind the application, challenge, possession key,
  evidence digest, policy ID/revision, assurance level, measured-boot state,
  Secure Boot state, debug state, code-integrity state, and a bounded validity
  window. Sessions retain this policy state and fail closed after policy
  revision or attestation-age changes.
- Optional hardware and extended device inventory are explicitly consented,
  schema- and aggregate-size-bounded, encrypted with a dedicated AES-256-GCM
  key, record-bound, HMAC-sealed, retention-bounded, excluded from ordinary
  logs, and accessible only through signed and independently approved admin
  actions. Extended application, adapter/DNS, time, display, and posture values
  remain diagnostics and are never authorization evidence.
- Internal trust-service requests and responses are independently
  authenticated, replay-bounded, size-bounded, dual-SPKI-pinned, and require
  mutual TLS in production.
- Core HTTPS requests retain CA/hostname validation, enforce two controlled
  SPKI trust anchors in production, reject redirects and compression, and
  bound headers and bodies.
- A V2-only core adapter wraps the unchanged V1 integration API. It requires
  mTLS with an allowlisted gateway certificate, distinct API credentials,
  signed fresh requests, globally consumed Redis nonces, exact route/body and
  response-schema allowlists, and exact-byte response signatures.
- Raw V1 session tokens remain inside AES-256-GCM encrypted, HMAC-sealed
  adapter records. Atomic adapter-alias rotation provides deterministic retry
  recovery without calling V1 session rotation or changing V1 source.
- Production secrets are loaded from absolute, non-symlink, permission-checked
  files and cannot be supplied ambiguously through inline environment values.
- Production Redis must use TLS, a dedicated non-default ACL user, a strong
  password, bounded commands, and explicit CA verification when configured.
- Off-host audit delivery is mTLS authenticated, SPKI pinned, HMAC protected,
  bounded, retried, and idempotent after a lost acknowledgement. Required
  collector failure removes readiness.
- Redis-backed authorization records have HMAC integrity and record-bound
  AES-256-GCM encryption.
- Durable audit startup verifies the complete retained chain and recovers only a
  valid final partial-write window.
- Production startup validates formats, key separation, application identity,
  encrypted payload requirements, Redis policy, and core request signing.
- Production SDK builds reject disconnected URLs, placeholder IDs, invalid
  Ed25519 points, placeholder TLS pins, fewer than two distinct TLS pins, and
  fewer than two distinct response-verification keys.
- Release tooling applies Authenticode and RFC 3161 timestamping before
  generating final-byte SLSA provenance, requires a protected Cosign key, and
  bounds SignTool execution.
- The production Compose package uses two gateway and two adapter replicas,
  immutable image digests, read-only non-root containers, dropped
  capabilities, no host ports, separate audit paths, and dedicated V2 edge,
  core, and egress networks that are not the V1 application network.
- Maintenance restart commands are restricted to one exact action, require
  independent admin approval, expire quickly, bind to the authenticated
  application/user/session/device/HWID/GPU/loader context, and require local
  confirmation. The SDK uses a planned Windows restart without forcing
  applications closed and reports the decision/result through the encrypted
  session.

## Tooling Limits

The following scanners were not installed in this workstation:

```text
Semgrep
clang-tidy
cppcheck
gitleaks
Trivy
Syft
Grype
Docker
```

MSVC `/analyze`, compiler warnings-as-errors, the source secret scan, `pnpm
audit`, and license inspection were completed. A final container build, image
scan, and scanner-generated SBOM remain deployment gates.

## Unresolved Production Gates

- The V2 adapter must be exercised against the deployed unchanged V1
  integration API with production certificates, pins, request credentials,
  Redis persistence, and lost-acknowledgement fault injection.
- Real staging TLS SPKI pins and two-pin rollover must be exercised.
- Authenticode signing and verification must use the protected release service.
- Production Redis TLS, ACL, failover, persistence, restore, and eviction
  behavior must be validated.
- Physical reboot, Windows update, GPU driver, laptop hybrid-GPU, desktop,
  eGPU, OS reinstall, and hardware-replacement behavior must be measured.
- Disk-full, core timeout, Redis latency, sustained load, burst/DDoS, and
  capacity tests must run in staging.
- The final container image must be built, scanned, and inventoried.
- Audit records must be shipped to an independent append-only collector.
- Production TPM/VBS evidence generation, trust roots, revocation policy, and
  remote verifier infrastructure are not provisioned or validated against real
  hardware by this source-only branch.
- The final real-Redis process integration must be rerun in an isolated staging
  environment; this workstation had no disposable Redis server configured.
- The workstation lacks the MSVC Spectre-mitigated x64 libraries, so the
  guarded production SDK build cannot complete here until that component is
  installed.
- An independent security review and penetration test remain required.

No test can make a native loader unpatchable on a machine controlled by an
attacker. The enforceable boundary is that a patched client cannot create the
server-held authorization required for the real protected operation.
