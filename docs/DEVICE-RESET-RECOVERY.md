# Device Reset And Recovery

## Normal Behavior

The same user can enter the same license on every loader launch. Restarting the
PC or loader should not require a reset:

- The Windows CNG device key is persisted by application ID.
- Primary machine/GPU IDs use stable hardware anchors.
- Lower-stability diagnostic evidence does not change the primary IDs.
- Each login still creates fresh ephemeral session keys.

## When Recovery Is Expected

- Motherboard or firmware UUID replacement
- Physical GPU replacement
- Windows user profile removal
- OS wipe that removes the persisted CNG key
- Security provider failure or key corruption
- Deliberate account transfer

A normal driver update, display name change, enumeration order change, or
loader restart should not require recovery when the stronger anchors remain.

## Automatic Same-Machine Device-Key Recovery

V2 can replace one stale Windows CNG device key without an SDK update when all
of these server-verified continuity conditions hold:

- The canonical machine identity is unchanged.
- The GPU identity is unchanged.
- At least two of `smbios_system_uuid`, `baseboard_serial`, and
  `system_serial` match the immutable enrollment baseline.
- No available board/system anchor conflicts with the enrollment baseline.
- The license still authenticates to the same RageAuth user.
- No automatic device-key recovery has occurred for that license in the
  previous seven days.

If that strict board/system quorum is unavailable, V2 can use an additional
application-scoped uniqueness quorum. It is enabled only when:

- At least 20 continuity bindings exist for the application.
- The complete bounded binding scan succeeds; truncated, corrupt, or
  unavailable evidence fails closed.
- At least 80 percent of bindings contain each identifier type being called
  unique.
- One matching board/system identifier is owned by exactly this binding.
- `processor_id` matches and is owned by exactly this binding.
- Either the GPU hardware ID or a matching memory/GPU serial identifier is
  owned by exactly this binding.
- No available board/system identifier conflicts with enrollment.

For a stale CNG device key, the canonical machine ID and GPU ID must still
match exactly. For ordinary HWID drift, the original protected CNG key must
still verify. CPU evidence is therefore supplemental and can never authorize
access by itself. "Unique" means observed once among this application's
complete enrolled population; it is not a claim that a CPU value is globally
unique or impossible to spoof.

A successful recovery runs under the per-user operation lock, revokes every
previous V2 session, rotates only the protected device-key binding, and emits
`v2_device_key_continuity_recovered`. Audit metadata records the evidence mode,
identifier kinds, population count, and uniqueness booleans without recording
raw hardware values. Failed quorum, conflicting telemetry, a changed GPU, a
changed canonical machine identity, or the cooldown continues to return
`RA2-105`.

This is a usability recovery path, not hardware attestation. A privileged
attacker controlling the client can falsify software-collected hardware data;
the signed administrator reset remains the authoritative recovery mechanism
for ambiguous cases.

## Signed Admin Endpoint

```http
DELETE /admin/v2/device-bindings/<rageauth-user-id>
x-admin-api-key: ...
x-admin-timestamp: ...
x-admin-nonce: ...
x-admin-signature: v1,hmac-sha256,...
```

The operation revokes all indexed v2 gateway sessions for the user, marks the
associated core sessions offline on a best-effort basis, removes the device-key
binding, and emits an admin audit event.

## Safe Transfer Procedure

1. Verify the customer's identity and license ownership.
2. Freeze or temporarily block the core license.
3. Revoke all core and gateway sessions.
4. Call the signed device-binding reset endpoint.
5. Tell the customer to enroll the intended device.
6. Unfreeze the license only for that controlled enrollment window.
7. Confirm the new device-key ID and expected HWID/GPU telemetry.
8. Review replay, mismatch, and IP alerts after enrollment.

Freezing is important. Without it, the old device and new device can race to be
the first key enrolled after reset.

## Separate HWID And GPU Reset

The core RageAuth HWID/GPU reset controls remain separate from the v2 device-key
binding. A real hardware replacement can require both:

- Reset only machine HWID for a motherboard/system identity change.
- Reset only GPU HWID for a physical GPU replacement.
- Reset the v2 device-key binding when the persisted CNG key is gone or the
  customer is transferring devices.

Do not automatically reset bindings in response to client-reported errors.

## Device-Key Preflight And Monitoring

A normal machine-HWID or GPU-ID reset does not erase the protected v2
device-key binding. On every later login, the gateway checks the persisted CNG
public-key ID before it calls core authentication, including when the client
submits a copied current HWID. A different key is rejected with
`device_key_mismatch`, cannot alter the core device record, and produces a
`v2_device_key_preflight_rejected` security event.

Security events contain a short domain-separated fingerprint for correlation,
not the raw public-key ID. Successful logins record the same correlation value,
so operators can compare normal and rejected device activity in the V2 Security
view without placing the full identifier in routine event metadata.

Only the separately authorized v2 device-key reset removes this possession
binding. Use it for a verified OS/profile loss or deliberate device transfer,
not as part of a routine HWID or GPU reset.
