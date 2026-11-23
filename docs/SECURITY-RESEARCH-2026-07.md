# RageAuth v2 Security Research Notes

Evidence date: 2026-07-29

## Terminology

"Military-grade security" is not a precise engineering standard. RageAuth uses
named controls and testable requirements instead. A deployment may claim FIPS
140-3 use only when it runs an approved configuration of a validated
cryptographic module listed by the NIST Cryptographic Module Validation
Program; selecting AES or SHA-256 alone is not a FIPS validation.

References:

- [NIST FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final)
- [NIST CMVP validated modules](https://csrc.nist.gov/Projects/cryptographic-module-validation-program/validated-modules)

## Attestation And Zero Trust

[NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) treats device and
subject authentication as separate, continuously evaluated decisions. RageAuth
therefore does not let a license, HWID string, or one successful login create
permanent device trust.

[RFC 9334, Remote ATtestation procedureS](https://www.rfc-editor.org/rfc/rfc9334.html)
separates the Attester, Verifier, and Relying Party. It also requires freshness,
appraisal policy, reference values/endorsements, and protection of potentially
identifying evidence. V2 follows this split:

- The Windows loader is the Attester.
- A pinned internal service is the Verifier.
- The gateway is the Relying Party.
- A one-use signed challenge supplies freshness.
- Version 2 verdicts bind the evidence digest, device key, policy revision,
  health claims, issue time, and expiry.

Microsoft documents measured boot, Secure Boot, TPM-backed claims, and VBS key
attestation as stronger device-health roots than ordinary client telemetry:

- [Windows Device Health Attestation](https://learn.microsoft.com/en-us/windows-server/security/device-health-attestation)
- [Control the health of Windows devices](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/protect-high-value-assets-by-controlling-the-health-of-windows-10-based-devices)
- [NCryptCreateClaim](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreateclaim)

## Auth-Swap And Emulation Findings

A native process on an attacker-controlled computer can be debugged, patched,
or replaced. No SDK-only branch can make that impossible. The enforceable
design is to make a local fake success insufficient:

1. The SDK pins the TLS endpoint and Ed25519 protocol key.
2. The gateway signs grants bound to application, loader, device, challenge,
   ephemeral key, and session.
3. The client proves a persisted, non-exportable device key on each login.
4. The no-prerequisite single-host profile combines the possession key with
   firmware/GPU anchors; the optional external-trust profile additionally
   requires a fresh TPM/VBS verifier verdict.
5. Protected artifacts/actions require a current one-use server authorization.
6. Session requests use nonce, timestamp, HMAC proof, encryption, and
   server-side replay state.
7. Loader versions and artifacts are allowlisted and digest-bound.

VM-name blacklists, timing tricks, packet padding, and symmetric secrets hidden
in a binary were not made trust roots. They are bypassable by a privileged
local attacker and create compatibility failures without proving physical
hardware.

## Release And Supply Chain

[NIST SP 800-218, Secure Software Development Framework](https://csrc.nist.gov/pubs/sp/800/218/final)
supports protected builds, provenance, release integrity, and vulnerability
response. V2 uses warnings-as-errors, static analysis support, hardened PE
flags, Authenticode release gates, dependency checks, and generated provenance.

[The Update Framework specification](https://theupdateframework.github.io/specification/latest/)
defines threshold roles and rollback/freeze protections for update metadata.
The current branch signs loader status and artifacts, but a production update
service should additionally use separate root/targets/snapshot/timestamp keys
or a maintained TUF implementation rather than inventing another updater.

[SLSA v1.2](https://slsa.dev/spec/v1.2/) defines build provenance requirements.
The local build emits an in-toto-compatible statement; a production claim still
requires a protected builder and signed provenance distribution.

Microsoft's
[Authenticode documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode)
supports publisher identity and on-disk integrity. Authenticode does not prove
that a running process has not been patched, so it complements rather than
replaces remote attestation and server-side authorization.

## Device Data Protection

RFC 9334 warns that attestation evidence can expose identifying information.
Detailed serial, posture, application, network, time, and display inventory is
therefore:

- opt-in and consent-versioned;
- transported only inside the encrypted pre-authentication envelope;
- encrypted at rest with a dedicated key and record-bound AES-GCM AAD;
- retained for a bounded period;
- excluded from routine logs and webhooks;
- revealed only by signed, independently approved admin requests;
- audited on every read and deletable through the admin API.

The extended collector deliberately excludes files, credentials, browser
data, process lists, SSIDs, MAC addresses, local IPs, NTP hostnames, install
paths, and uninstall commands. Registry-reported application inventory is not
a guaranteed list of every program, and client-reported posture is never used
as attestation or authorization evidence.

## Remaining Security Gates

- Provision and independently review the real TPM/VBS verifier, roots,
  endorsements, revocation, and reference-value policy.
- Test physical systems across supported OEM, GPU, storage, Windows update, and
  firmware combinations.
- Put production signing keys in an HSM-backed service and test rollover.
- Use a validated cryptographic module if a contractual FIPS requirement
  applies.
- Complete real Redis failover, proxy, load, DDoS, and recovery tests.
- Obtain an independent penetration test and privacy review before deployment.
