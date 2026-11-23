# RageAuth V2 Production Trust Services

This document defines the production-only trust services introduced by the V2
hardening branch. These interfaces are fail closed. They do not contain
development fallback keys and are not deployed by this branch.

## Security boundary

The public gateway must not hold the V2 Ed25519 signing private key or an
administrator approval private key in production. Device storage claims are
telemetry until a remote verifier validates cryptographic evidence.

Production startup now requires:

- `V2_SIGNING_PROVIDER=remote`.
- `V2_DEVICE_ATTESTATION_MODE=required`.
- `V2_ATTESTATION_VERDICT_VERSION=2`.
- A pinned attestation policy ID and reviewed minimum revision.
- `V2_REJECT_SOFTWARE_DEVICE_KEYS=true`.
- `REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS=true`.
- A pinned HTTPS signing service and attestation verifier.
- A pinned off-host append-only audit collector.
- An Ed25519 public key for independent admin approvals.

The HSM, TPM attestation trust policy, code-signing certificate, passkey
credentials, client certificates, and their private keys must be provisioned
outside this repository.

## V2 core adapter

The core adapter is a private V2 service, not a V1 modification. Gateway
replicas connect to their paired adapter over mTLS and two controlled SPKI
pins. The adapter additionally requires an allowlisted gateway certificate
fingerprint, distinct API credentials, a transcript HMAC, a fresh timestamp,
and a globally consumed Redis nonce. It signs the exact response bytes for the
gateway.

The adapter connects to the unchanged V1 integration API over normal CA and
hostname validation plus current/backup SPKI pins. Only exact allowlisted
methods, paths, request fields, statuses, and response schemas are accepted;
redirects, compression, malformed UTF-8/JSON, and oversized responses fail
closed. Existing V1 credentials are mounted into the adapter only.

V1 session tokens are replaced at the boundary with random adapter aliases.
The raw V1 token is AES-256-GCM encrypted in Redis and the full record is
sealed with a separate HMAC. Adapter aliases rotate atomically and retain a
bounded encrypted recovery link, so V2 retries never depend on V1 rotation.
See `CORE-ROTATION-IDEMPOTENCY-CONTRACT.md`.

Production requires a private adapter server CA, a gateway client CA,
current/backup adapter certificates, separately provisioned index/encryption/
record-signing keys, and a dedicated TLS Redis ACL identity. Adapter and
gateway Redis identities must not be shared.

## Internal service transport

The signing, attestation, and audit clients use fixed HTTPS URLs. Redirects,
URL credentials, query strings, fragments, compressed responses, malformed
UTF-8, oversized bodies, hostname failures, and SPKI-pin mismatches are
rejected. Production configures distinct current and backup SPKI pins for each
service so rotation can overlap without disabling verification.

Every request includes:

```text
x-rageauth-service-timestamp: <unix-seconds>
x-rageauth-service-nonce: <24 random bytes, base64url>
x-rageauth-service-signature: v1,hmac-sha256,<signature>
```

The request signature is HMAC-SHA-256 over:

```text
rageauth-internal-service/v1
POST
<exact URL path>
<lowercase SHA-256 of request body>
<timestamp>
<nonce>
```

Every response must include:

```text
x-rageauth-service-signature: v1,hmac-sha256,<signature>
```

The response signature is HMAC-SHA-256 over:

```text
rageauth-internal-service-response/v1
<HTTP status>
<lowercase SHA-256 of response body>
<request timestamp>
<request nonce>
```

Each service must enforce a short timestamp window and atomically consume each
request nonce. The HMAC keys for signing, attestation, and audit delivery must
be distinct. Use
`INTERNAL_SERVICE_CLIENT_CERT_B64` and
`INTERNAL_SERVICE_CLIENT_KEY_B64` to add direct client-certificate
authentication. Set `INTERNAL_SERVICE_REQUIRE_MTLS=true` after the trust
services require that certificate.

## Remote signing service

Request:

```json
{
  "version": 1,
  "operation": "ed25519_sign",
  "key_id": "production-key-2026-01",
  "message": "<canonical base64url>"
}
```

Success response:

```json
{
  "version": 1,
  "algorithm": "ed25519",
  "key_id": "production-key-2026-01",
  "signature": "<64-byte Ed25519 signature, base64url>"
}
```

The gateway verifies every returned signature against
`V2_SIGNING_PUBLIC_KEY_B64URL`. The signing service must:

1. Keep the private key in an HSM or managed signing service.
2. Permit only the gateway service identity.
3. Accept only the configured key ID and Ed25519 operation.
4. Parse and allowlist the `rageauth-v2` signed-message grammar.
5. rate-limit, audit, and replay-protect every request.
6. expose no key export, arbitrary key-management, or debug operation.

Readiness signs a short-lived canonical `signing_health` message in the same
`rageauth-v2` compact-token grammar. The signing service must explicitly
allowlist that message type. An unavailable or incorrect signer makes the
gateway not ready and prevents signed protocol output.

## Device attestation verifier

The C++ SDK accepts a `DeviceAttestationProvider`. The callback receives the
signed login challenge ID, public device-key identity, and a borrowed
`NCRYPT_KEY_HANDLE`. It returns an opaque Windows TPM or VBS attestation
statement and an optional certificate chain. The callback must not close or
take ownership of the borrowed handle.

Supported evidence formats:

- `windows-tpm-key-attestation-v1`
- `windows-vbs-key-attestation-v1`

Production sets `V2_ATTESTATION_VERDICT_VERSION=2`, pins an exact
`V2_ATTESTATION_POLICY_ID`, and configures the minimum accepted policy
revision. The gateway sends:

```json
{
  "version": 2,
  "operation": "verify_device_key",
  "request_id": "<18 random bytes, base64url>",
  "application_id": "<UUID>",
  "challenge_id": "<signed one-use login challenge ID>",
  "loader_version": "2.0.0",
  "device_key": {
    "algorithm": "ecdsa-p256-sha256",
    "key_id": "<SHA-256 public-key ID>",
    "storage_claim": "hardware",
    "x": "<P-256 x coordinate>",
    "y": "<P-256 y coordinate>"
  },
  "evidence": {
    "format": "windows-tpm-key-attestation-v1",
    "statement": "<canonical base64url>",
    "certificate_chain": []
  }
}
```

The verifier response has an exact version 2 schema:

```json
{
  "version": 2,
  "request_id": "<same request ID>",
  "application_id": "<same UUID>",
  "challenge_id": "<same challenge ID>",
  "device_key_id": "<same public-key ID>",
  "evidence_sha256": "<SHA-256 of the canonical evidence object>",
  "verdict_id": "<unique base64url verdict ID>",
  "policy_id": "rageauth-device-policy-v2",
  "policy_revision": 7,
  "verified_at": 1785360000,
  "expires_at": 1785360030,
  "verified": true,
  "assurance": "tpm2",
  "reason_code": "verified",
  "claims": {
    "secure_boot": true,
    "measured_boot": true,
    "debug_disabled": true,
    "code_integrity": "enforced",
    "vbs_status": "not_required"
  }
}
```

`assurance` may be `tpm2` or `vbs` only for an accepted verdict. The verifier
must use a maintained platform attestation library or service and validate:

1. The statement signature and EK/AIK or VBS trust chain.
2. The TPM version and approved manufacturer/root policy.
3. The signed one-use `challenge_id` as the attestation nonce.
4. The attested subject key against `x`, `y`, and `device_key_id`.
5. Non-exportable key policy and acceptable boot/security claims.
6. Certificate revocation and policy freshness where supported.
7. The exact canonical evidence digest returned to the gateway.
8. The configured policy ID and a monotonic reviewed policy revision.

The gateway accepts a verdict only when it is within
`V2_ATTESTATION_MAX_VERDICT_AGE_SECONDS`, has not expired, and has a lifetime
of at most five minutes. Secure Boot, measured boot, debug-disabled, and
enforced code-integrity claims must all be true. A VBS assurance verdict also
requires `vbs_status=running`.

The accepted policy ID, revision, verdict ID, assurance, and verification time
are copied into the integrity-protected gateway session. Raising the minimum
policy revision revokes sessions issued under an older policy. Sessions may be
rotated only until `V2_ATTESTATION_SESSION_MAX_AGE_SECONDS`; after that the user
performs the normal license login again to obtain fresh evidence.

Version 1 verdicts remain available only for non-production compatibility
testing. Production startup rejects them.

Do not infer attestation from the client-supplied `storage_claim`.

## Off-host audit collector

Production sets `REMOTE_AUDIT_REQUIRED=true`. The collector receives the same
redacted, integrity-chained security records written locally. It must be on a
separate trust boundary and enforce append-only retention.

Append request:

```json
{
  "version": 1,
  "operation": "append_security_events",
  "request_id": "<stable random id>",
  "records": ["<bounded redacted records>"]
}
```

Success response:

```json
{
  "version": 1,
  "request_id": "<same id>",
  "accepted_count": 1,
  "cursor": "<durable collector cursor>"
}
```

The collector must persist the batch before acknowledging it and deduplicate
`request_id`. The gateway retries a batch with the same ID after a lost
acknowledgement. Queue overflow, a malformed acknowledgement, or collector
failure makes production readiness fail. The collector uses the internal
service request/response HMAC, mTLS identity, hostname verification, and
current/backup SPKI pins described above.

## Independent admin approval

The gateway stores only
`LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL`. The corresponding Ed25519
private key belongs in a separate approval service or operator device. A
passkey-authenticated approval service can sign the canonical action after a
second operator reviews it.

Destructive requests require:

```text
x-admin-approval-timestamp: <unix-seconds>
x-admin-approval-nonce: <random base64url>
x-admin-approval-signature: v1,ed25519,<signature>
```

The Ed25519 signature covers:

```text
rageauth-admin-dual-control/v1
<HTTP method>
<exact path and query>
<request-body SHA-256>
<primary admin timestamp>
<primary admin nonce>
<approval timestamp>
<approval nonce>
```

Approval nonces are consumed atomically. Loader stop/update changes, V2
device-binding resets, and maintenance-restart creation or cancellation
require this second signature.

## Release controls

`sdk/scripts/build-production.ps1` enables static analysis and Spectre
mitigations, runs all native tests, checks the executable for x64, high-entropy
ASLR, DEP, CFG, CET, and EH-continuation protection, and emits unsigned build
metadata bound to the exact pre-signing digest and immutable source revision.

The Visual Studio Spectre-mitigated libraries are a production prerequisite.
The build intentionally fails with `MSB8040` when they are absent.

`sign-release.ps1` requires SHA-256 Authenticode signing and an RFC 3161
timestamp, then generates provenance from the final signed bytes and signs that
statement with a KMS, HSM, or hardware-token Cosign key. SignTool operations
are time bounded. `verify-release.ps1` requires the expected certificate
thumbprint, a code-signing EKU, a trusted timestamp, matching final-byte
provenance, and a valid provenance signature. Generating JSON alone does not
claim a SLSA level.

## Rollout

1. Build the signing and attestation services in an isolated trust account.
2. Provision HSM, attestation roots/policy, mTLS identities, and SPKI pins.
3. Integrate the SDK attestation callback and test on supported TPM 2.0/VBS
   hardware.
4. Configure the independent approval public key.
5. Provision the off-host append-only audit collector.
6. Run gateway, native, Redis, and trust-service tests in staging.
7. Authenticode-sign the final loader and sign its provenance.
8. Complete the deployment checklist and independent review.

No production deployment should occur before all eight steps have evidence.
