# Server-Held Authorization

## Why This Is Required

Any loader executable can be patched on the owner's computer. A cracker can
force a local `if (authenticated)` branch to return true, skip an SDK call, or
replace UI text. Local anti-tamper checks only increase effort.

Auth-swap resistance becomes enforceable when the valuable result does not
exist behind that local branch.

## Recommended Pattern

```text
license login
  -> signed short-lived session
  -> server membership recheck
  -> one-use protected-action ticket
  -> same-session ticket redemption
  -> server executes or releases the specific operation
```

The operation service must verify:

- Signed gateway identity or an internal authenticated channel
- Current RageAuth membership
- Application ID and loader version
- Session/user/device binding
- Ticket expiration and one-use state
- Requested artifact/action identifier
- Abuse and revocation state

## Strongest Option

Keep the actual valuable operation on the server. Send only input and return
the result. A patched loader can call only operations permitted by the current
server session, and revocation stops future calls.

Examples:

- Server-side job execution
- Feature-specific API response
- Per-request content transformation
- Matchmaking or entitlement-controlled service
- Short-lived remote computation

## Downloadable Payloads

If the product must download executable payload bytes, no design can prevent an
authorized user from capturing those bytes after decryption. Reduce the value
of capture:

- Generate a unique payload or watermark per session/user.
- Encrypt each payload with a one-time per-session key.
- Deliver only after ticket redemption and membership recheck.
- Bind manifest, digest, size, version, and ticket to the session.
- Use short expiry and one download.
- Revoke leaked builds and rotate payload versions.
- Keep critical logic or data server-side.

Do not use a static public download URL. Do not embed a global payload key in
the loader.

## RC Gateway Status

The isolated gateway issues and redeems a one-use ticket, signs an artifact
manifest, and delivers the configured artifact in ordered encrypted chunks.
The C++ SDK verifies chunk bindings and the complete signed SHA-256 before a
temporary download may be promoted.

This implements authenticated delivery, not irreversible client-side secrecy.
An authorized user can still capture executable bytes after verification. Keep
the highest-value operation server-side whenever possible, and treat artifact
mounting, review, signing, and release control as deployment prerequisites.
