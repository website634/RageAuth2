# V2 Developer Access

RageAuth V2 supports a restricted `developer` administrator role in addition to the
existing full `admin` role. The role is enforced by the backend on every request;
the portal navigation and controls mirror the backend policy but are not the
security boundary.

## Allowed operations

A developer may only act on application IDs assigned to their account:

- list assigned applications and read an assigned application's public details;
- view the application API key and live public SDK configuration;
- list, inspect, upload, replace, download, and delete application files;
- list licenses and inspect one license;
- generate unique license keys in bulk;
- reset the machine HWID for an existing license;
- read license types;
- read and save per-application key-generator defaults; and
- read or dismiss only their own `GenerateLicensesInBulk` tasks.

The generator supports 1 to 1,000 keys per task, preset plans, lifetime licenses,
or custom durations in minutes, hours, days, weeks, months, and years. It also
supports configurable masks and upper-case, lower-case, mixed, numeric, and hex
character sets. Duration is bounded to ten years unless lifetime is selected.
The selected amount, duration mode, mask, and character set are stored separately
for each application and loaded the next time that application is selected.

## Denied operations

A developer cannot:

- delete, ban, unban, freeze, unfreeze, or add time to a license;
- reset GPU HWID or the V2 protected device key;
- access users, hardware inventory, maintenance, loader control, security,
  settings, resellers, or other applications;
- regenerate any credential; or
- read API secrets, Admin API keys, file-encryption keys, request-signing keys, or
  response-signing keys.

The public SDK configuration endpoint returns only the active gateway URL,
application ID, accepted loader version, signing key ID, public verification key,
backup public key metadata, TLS SPKI pins, TLS CA certificate filename, and current loader status. Active values
are checked against the running application gateway instead of being copied from
portal state.

## Security behavior

- Existing full administrators retain their current behavior and token format.
- A role or application-scope change invalidates the account's existing access and
  refresh tokens.
- A developer account cannot approve sensitive administrator actions.
- Application reads redact all private credentials before serialization.
- Task reads verify both task type and application ownership.
- Generator defaults use a UUID-derived path, bounded JSON input, no-follow reads,
  atomic replacement, and server-side validation of masks and durations.

## Release verification

The September 2026 release was verified with:

- 264 backend tests passing;
- 65 gateway security/backtest checks passing, with 23 optional C++ checks skipped
  because that test runtime was not configured;
- frontend type checking, linting, and a production build passing;
- browser checks at 1,440 px and 390 px in light and dark modes;
- a live 37-minute license generation, retrieval, authorization, and cleanup test;
- live checks of all three assigned applications' public SDK configuration;
- explicit denial checks for credential regeneration and destructive operations;
- verification that stale privileged tokens are rejected after the role change; and
- container identity verification showing that V1 and its SDK-facing services were
  not redeployed or modified.

No SDK change is required for this portal role. V1 remains a separate deployment.
