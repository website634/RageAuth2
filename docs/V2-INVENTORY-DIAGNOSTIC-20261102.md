# Diagnose the V2 local inventory error without changing the loader

## Customer steps

1. Run `RageAuth-Inventory-Diagnostic.exe` as a normal Windows user. Do not
   replace your loader or run this as administrator just for this test.
2. Read the collection notice. Type `YES` to run or press ENTER to cancel.
3. Send a screenshot of the diagnostic output to support. Do not send your
   license key, serial numbers or private keys.

The default mode matches the old SDK's basic hardware collector. It reports
only category counts, item counts, value-byte counts and collection timings.
The underlying collector reads hardware values into memory, but those values
are never printed or sent to a server. The inventory object's destructor wipes
its retained strings. The utility does not change settings, bindings or files.

If the developer confirms the loader uses extended collection, run this
command instead and read the additional collection notice:

```powershell
.\RageAuth-Inventory-Diagnostic.exe --extended
```

Extended mode also inspects software, security posture, network/time settings
and display entries in memory; it still prints counts and sizes only. Do not
enable extended mode unless testing that loader configuration is necessary.

The diagnostic is a separate, unsigned test utility, not a replacement loader.
Do not disable Windows security tools to run it. A publisher-signed build can
be supplied by the developer if required by the customer's Windows policy.

## Reading the results

- `legacy_collector_result=would_throw_inventory_error` reproduces one of the
  old SDK's final rejection conditions in the selected collection mode.
- `item_limit_exceeded=yes` identifies an item-count overflow.
- `value_limit_exceeded=yes` identifies an inventory-value byte overflow.
- `empty=yes` identifies a collection that produced no entries.
- `collector_exception_stage=...` identifies a collector that threw an earlier
  exception; it is not the same as a final budget failure.
- `would_accept` means this diagnostic did not reproduce that final check.
  Ask for the actual loader build and its inventory options instead of
  assuming that a key or Windows setting is faulty.

Counts can differ between launches as devices or configuration change.
The diagnostic cannot establish a customer's identity or whether their license
should be accepted. It does not authenticate and cannot grant access.

## Available remedies

The standard SDK compiles the inventory-provider callback and collection mode
into the loader. It does not read a backend policy to skip that callback.
The callback runs before `POST /v2/auth/login`. Making inventory optional on
the backend therefore does not prevent a callback exception on the client.

Check the actual developer's loader for an existing, documented optional
inventory setting. If it has one, use it without disabling core HWID/GPU or
device-key verification. The standard SDK examples have no runtime opt-out.
Do not assume a setting exists in a custom executable without inspecting it.

If the final budget bug is reproduced and there is no existing runtime opt-out,
the durable remedy is the single-header bounds patch and a loader rebuild.
Do not alter the customer's disk/GPU/firmware, disable Windows protections,
or reset their license in an attempt to bypass this local exception.

## Build and tests

This diagnostic was compiled against the untouched RC8.16 developer include
directory, not the locally patched SDK header. It replays the original
collector stages and the original final budget predicate. It does not call
the new bounding helper, which would hide the original overflow.

The `--self-test` mode checks empty input and exact/over-limit boundaries
without reading the machine's inventory. The `--consent --no-pause` flags
are available for explicitly authorized noninteractive collection tests.
