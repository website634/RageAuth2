# RageAuth v2 Threat Model

## Security Objective

RageAuth v2 is designed so that network substitution, copied licenses,
replayed traffic, copied HWID strings, and forged gateway responses do not
produce a valid protected authorization.

It does not claim that a native loader on an attacker-controlled PC is
unpatchable. The final protected asset or operation must remain server-side.

## Protected Assets

- Valid license membership and expiration state
- Gateway and core sessions
- Session proof and encryption keys
- Device enrollment
- Loader online/update state
- Protected artifact authorization
- Admin controls and signing keys
- Independent administrator approval private key
- Core API credentials and request-signing key
- HSM-held Ed25519 private signing key
- TPM/VBS attestation roots and verifier policy
- Consented raw device inventory/posture and its dedicated encryption key

## Attacker Classes

| Attacker | Control |
| --- | --- |
| Network observer | TLS plus encrypted authenticated session envelopes |
| Network modifier | CA validation, hostname validation, SPKI pins, Ed25519 signatures |
| Fake gateway or DNS swap | SPKI pins and pinned Ed25519 verification key |
| Request replayer | Timestamp, random nonce, Redis atomic one-use storage, HMAC proof |
| License sharer on another PC | Core HWID/GPU checks plus enrolled device possession key |
| Client copying HWID strings | Device-key proof remains required |
| Stolen session token holder | Independent X25519-derived proof key remains required |
| Redis record modifier | HMAC integrity envelopes and record-bound AES-GCM |
| Admin API replayer | Primary signature plus independent Ed25519 approval, timestamps, nonces, atomic replay checks |
| Gateway process key theft | Signing private key remains in a separate pinned signer service |
| Spoofed hardware claim | Firmware/GPU evidence is combined with proof of the enrolled non-exportable device key; privileged local spoofing remains a documented limit |
| Optional external attestation | When enabled, evidence digest, policy revision, boot claims, issue time, expiry, challenge, and device key are verifier-bound |
| Raw inventory disclosure | Encrypted storage, bounded retention, independent admin approval, no-store responses, and access audit |
| Remote restart abuse | Exact restart-only schema, dual-control creation, signed device-bound manifest, local confirmation, bounded lifetime/countdown, and no forced app closure |
| Patched loader | Cannot receive real server-held operation without current server authorization |

TLS does not conceal destination IPs, connection timing, byte counts, or all
traffic patterns. RageAuth does not attempt to become invisible to monitoring
tools. Security does not depend on packet padding, field-order randomization, or
a shared symmetric secret embedded in the loader.

## Auth-Swap Resistance

A replacement gateway cannot sign a challenge, login grant, loader status, or
artifact manifest with the pinned Ed25519 key. A redirected TLS connection must
also match one of the compiled SPKI pins. The SDK verifies the signed fields
against its own application, ephemeral key, nonce, machine ID, GPU ID, device
key, loader version, and challenge ID.

Changing only a local `success` branch can make a fake UI say "accepted", but
it cannot create the X25519-derived proof key or a valid one-use artifact
authorization. This property holds only when the valuable action is on the
server. Bundling the entire payload locally makes local patching sufficient.

## Device And License Sharing

The first successful login binds the RageAuth user to a non-exportable P-256
device key. Later logins must prove possession of that key. Copying the license,
machine hash, GPU hash, or network transcript to another device is insufficient.
The gateway compares that key before core authentication, even when the copied
machine hash still equals the current core binding, so a rejected device cannot
poison the core device record after an HWID reset. Normal HWID and GPU resets do
not remove this stronger possession binding.

Important limits:

- A stolen unused license can be enrolled by the first person who uses it.
- A privileged attacker on the enrolled PC can ask the legitimate local key
  provider to sign even if the private key is non-exportable.
- The supported single-host profile deliberately uses software CNG storage so
  users do not need TPM, Secure Boot, HVCI, or virtualization.
- The `storage` field is telemetry and is not trusted as attestation.
- A privileged local attacker can invoke or replace client-side collectors.
  The possession key and server-side authorization raise the barrier but do not
  make an attacker-controlled PC an independent trust root.
- The optional external-trust profile retains the fail-closed TPM/VBS verifier
  protocol for operators that provision and validate that infrastructure.

## Hardware Identity Policy

Primary IDs use the strongest stable anchor available. Low-stability evidence
does not alter the primary IDs. This avoids false resets from enumeration order,
display labels, RAM changes, Windows reinstall metadata, and GPU driver revision
changes when a stronger anchor remains available.

The GPU identity preference is a vendor-reported physical UUID (currently
NVIDIA NVML), then Windows device container ID, PCI hardware tuple, PCI instance
ID, and a bounded fallback. NVIDIA documents its NVML UUID as globally unique
and immutable for the physical device. There is no equivalent universal public
identifier across every AMD/Intel/NVIDIA configuration, so fallback confidence
is lower and the PCI tuple is not a unique serial. The machine identity prefers
SMBIOS UUID, then stable board/system serial evidence, the persisted device-key
anchor, and lower-confidence OS/processor fallbacks.

Normal restarts, GPU driver revisions, display-name changes, and device
enumeration order do not change the primary ID when the same stronger anchor is
still present. GPU replacement is expected to change the GPU ID. Firmware
replacement, an OS/key-store wipe, or moving to another Windows account may
require controlled device re-enrollment.

HWID and GPU ID are supplemental binding signals, not secrets and not proof of
unmodified code or unique physical hardware. The persisted possession key is
the stronger identity.

Detailed device inventory and posture are optional support telemetry, not an
authorization factor. The extended profile can include raw serials,
registry-reported application display metadata, active adapter/DNS
configuration, Windows Time configuration, displays, and self-reported Windows
security state. Collection requires an explicit SDK callback and versioned
consent notice. Values are encrypted in transit and at rest, excluded from
routine logs, retained for a bounded period, and revealed only through
independently approved admin access. Portable applications and some Store
packages can be absent, client posture can be forged by a modified process, and
time configuration is not proof of clock accuracy. See
`HARDWARE-INVENTORY.md`.

## Session Security

- Login challenges expire in 10 to 60 seconds and are consumed atomically.
- Session proof material is derived from fresh X25519 keys with HKDF-SHA-256.
- Every protected request has an HMAC-SHA-256 proof over method, path, encrypted
  body hash, timestamp, nonce, and bearer token.
- Every request body and successful response uses AES-256-GCM with direction,
  method, path, and token as associated data.
- Session and admin nonces are stored atomically in Redis.
- Rotation creates fresh X25519 material and rotates the upstream core session.
- Device reset revokes indexed gateway sessions and marks core sessions offline.
- Signed tokens and errors use exact schemas, bounded lifetimes, strict UTF-8,
  and display-text controls before any client message is shown.
- Maintenance restarts are one-use state transitions. The client accepts only
  an Ed25519-signed `restart` action bound to its current user, session,
  possession key, HWID, GPU, application, and loader. User confirmation is
  mandatory and the Windows request never forces applications closed.

## Server Storage Security

Production requires Redis. Session, challenge, device-binding, artifact-ticket,
and loader-status records are HMAC authenticated with domain separation.
Encrypted core tokens and proof keys are bound to their exact session hash and
purpose through AES-GCM associated data.

Optional device inventory and posture use a distinct AES-256-GCM key. Associated
data binds the application, user, possession key, inventory digest, and consent
version. A device reset deletes the retained snapshot.

Redis must still be private and authenticated. Integrity envelopes limit record
tampering; they do not protect against an attacker deleting records, exhausting
capacity, or controlling the gateway process itself.

Local audit records form an HMAC-linked sequence with durable flushes. Startup
verifies the complete retained chain and only repairs a valid final
partial-write window. This detects edits, insertion, and reordering inside the
retained chain, but a local file alone cannot prove that an attacker deleted the
entire history or replaced it with a separately valid new history. Production
needs per-replica files shipped to an append-only collector with independent
retention and sequence monitoring.

## Residual Risks

1. A patched or emulated client can invoke legitimate protocol code on the
   already enrolled PC.
2. Runtime process memory can contain active credentials while requests run.
3. Downloaded executable payloads can be captured after decryption.
4. First enrollment depends on secure license delivery.
5. Device reset has a re-enrollment race unless the core license is frozen
   during transfer.
6. A compromised HSM signer, admin approval signer, gateway host, attestation
   verifier, core service, or build-signing system defeats its trust domain.
7. Availability attacks require edge controls, capacity planning, and network
   protection in addition to application rate limits.
8. Core-adapter session recovery depends on available, durable, integrity-
   protected Redis state. Loss of that state fails closed and requires a new
   license login; it does not fall back to direct V1 rotation.
9. Hardware compatibility, Redis failover, TLS pin rotation, Authenticode, and
   load behavior require staging evidence on the actual production stack.
10. Dependency, operating-system, reverse-proxy, container, and signing-service
    compromise remain supply-chain and infrastructure risks.
11. Attestation availability and hardware compatibility can deny valid clients;
    rollout requires measured staging evidence and a controlled recovery path.
12. Firmware and Windows may expose missing, placeholder, or non-unique serials;
    inventory is diagnostic and cannot establish physical uniqueness.
13. Detailed inventory is identifying data and requires a deployment-specific
    privacy notice, access policy, and retention/legal review.
14. A modified client can decline, ignore, or falsely report a maintenance
    restart. The signed protocol prevents command substitution; it cannot force
    a PC controlled by an attacker to reboot or prove that reboot completed.

## Required Architecture

Use the loader as an authenticated client, not as the final policy authority.
The trusted server must recheck membership and execute or deliver the valuable
operation only after a current one-use authorization succeeds.
