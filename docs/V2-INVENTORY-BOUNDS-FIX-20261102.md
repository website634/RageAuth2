# V2 Windows inventory bounds fix

## Error

`Login error: No bounded Windows hardware inventory is available`

This exception is raised by the Windows inventory collector in the loader.
In the standard V2 SDK flow it occurs after the login challenge, but before
the encrypted license-login request is submitted. A backend update or license
HWID reset cannot fix an exception thrown at this point on the client.

The old message covers an empty inventory, too many items, and too many value
bytes. It does not identify which condition occurred on an affected PC.

## Confirmed collector bug

Basic inventory permits 96 items and 24 KiB of values. Some collectors check
the item limit only before adding a whole device, and system collection adds
more items afterward. A valid machine can therefore produce more than 96
items. The final check then rejects the entire inventory and aborts login.
The value-byte limit can also be exceeded by otherwise valid basic entries.

The patch bounds the final inventory before validation. Hardware identifier
entries are retained before descriptive entries when either budget is full.
Omitted values are wiped, and the retained inventory is canonically sorted.
Empty inventory is still rejected. Existing protocol limits are not raised.

This confirms a source-level cause for this error, not the exact item count
or configuration on the customer's PC. Retest the affected loader after
rebuilding to confirm that it resolves their case.

## Developer integration

1. Replace only `rageauth_hardware_inventory.hpp` in the existing V2 SDK
   include directory with the header in this patch package.
2. Keep the existing collector options, privacy/consent configuration, SDK
   configuration, application ID, public keys, TLS pins and gateway URL.
3. Clean and rebuild the loader so it incorporates the updated header.
4. Re-sign the executable if the released loader is publisher-signed.
5. Have the affected user retry with the rebuilt loader. Confirm that the
   license-login request now reaches the gateway and review its result.

Do not enable extended device/software collection merely to work around this
error. Do not disable inventory validation, TLS verification or HWID checks.
Do not reset a user's bindings just to address this local inventory exception.

No gateway/backend changes, protocol changes, HWID/GPU fingerprint changes,
device-key changes, or database migrations are needed for this patch. Existing
compiled loaders must be rebuilt; the server cannot inject this fix into them.

## Verification

`sdk/hardware_inventory_tests.cpp` compiled with MSVC C++17, warnings as errors,
optimization and assertions enabled, then exited successfully on Windows.
The tests cover:

- Reproduction of the 96-item overflow using the real system collector.
- Preservation of a hardware identifier when the item budget is exhausted.
- Basic 24 KiB and extended 256 KiB value-budget enforcement.
- Reapplying limits without changing an already bounded inventory.
- Empty and zero-budget input handling.
- Existing basic and extended real-machine inventory validation.

The test does not contact RageAuth or transmit the collected inventory.

This is a local developer patch. It has not been deployed, applied to released
SDK package directories, or verified on the affected customer's device.
