# RageAuth v2 Device Inventory And Posture

## Security And Privacy Boundary

Device inventory is optional support and posture telemetry. It is not proof
that the loader is genuine and is never an authorization factor. Access still
depends on the license, enrolled possession key, server-side membership, and
the signed session protocol. TPM/VBS attestation is optional and is not enabled
in the no-prerequisite single-host profile.

Both SDK collection modes are disabled by default. Enable either mode only
after displaying the exact privacy notice identified by `consent_version` and
obtaining any consent required for the deployment.

The gateway stores the snapshot only when
`V2_HARDWARE_INVENTORY_MODE=optional`. Raw values are encrypted in transit and
at rest, excluded from normal logs and webhooks, retained for a bounded period,
and available only through signed and independently approved admin access.

## Collection Profiles

| Profile | SDK call | Scope |
| --- | --- | --- |
| Hardware | `collect(consent)` | Firmware, board, CPU, memory, storage, GPU, OS, and basic security fields |
| Extended | `collect(consent, CollectionOptions::extended())` | Hardware plus posture, registry-reported applications, active adapters and DNS, Windows Time configuration, and displays |

The extended profile does not change license login or device-binding logic. If
collection fails its strict bounds, login fails closed instead of sending a
partial unvalidated object.

## Hardware Fields

The collector reports values Windows or firmware actually exposes:

| Category | Examples |
| --- | --- |
| System | Manufacturer, model, family, SKU, system serial, SMBIOS UUID |
| Baseboard/chassis | Manufacturer, model, version, serial, asset tag |
| BIOS | Vendor, version, release date |
| Processor | Socket, model, processor ID, serial/part number when exposed |
| Memory | Locator, capacity, speed, manufacturer, serial, part, asset tag |
| Storage | Vendor, model, firmware, capacity, bus type, serial |
| GPU | Description, vendor UUID when supported, PCI hardware ID, instance ID, container ID |
| Operating system | Windows product/build, architecture, memory capacity |

NVIDIA's NVML UUID is collected when the official driver API exposes it. Other
GPU serial numbers are usually unavailable through supported Windows
interfaces. RageAuth omits unavailable and placeholder identifiers instead of
inventing values. The raw vendor UUID is present only in the separately
consented encrypted inventory; routine authentication sends its
domain-separated digest.

## Security Posture Fields

| Field | Meaning |
| --- | --- |
| `tpm_available`, `tpm_2_0_available`, `tpm_version`, `tpm_interface` | TPM Base Services device information |
| `secure_boot_query_available`, `secure_boot_enabled` | Current Windows Secure Boot state, or `unknown` |
| `measured_boot_log_available` | A current SRTM TCG/WBCL log is available; this does not validate the log |
| `code_integrity_enabled` | Windows kernel code integrity reports enabled |
| `test_signing_enabled`, `test_build` | Test-signing or test-build state |
| `kernel_debug_mode_enabled` | Windows code-integrity debug mode state |
| `hvci_kernel_mode_enabled`, `hvci_audit_mode`, `hvci_strict_mode` | Code-integrity API HVCI flags |
| `hvci_configured_runtime`, `hvci_running`, `vbs_status` | Device Guard configured and effective runtime state |
| `iommu_dma_protection_available` | Device Guard reports DMA/IOMMU protection capability |
| `kernel_ci_policy`, `usermode_ci_policy` | Off, audit, or enforced policy |
| `vulnerable_driver_blocklist_setting` | Explicit registry state, if present |
| `vulnerable_driver_blocklist_effective_hint` | Bounded hint based on explicit state and HVCI; `unknown` is preserved |

`device_guard_query_available=false` means the WMI provider could not return a
result. It must not be interpreted as a security feature being disabled.
Likewise, `unknown` remains unknown rather than being converted to a pass or
fail.

These fields are self-reported diagnostics and are not enforced by the
single-host profile. A deployment that explicitly enables the optional
external attestation verifier may enforce a fresh nonce-bound platform policy.

The implementation follows Microsoft interfaces and semantics:

- [TPM device information](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_getdeviceinfo)
- [Measured-boot TCG log](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_get_tcg_log_ex)
- [Code-integrity system information](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)
- [VBS and memory-integrity state](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)
- [Microsoft vulnerable-driver blocklist](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)

## Extended Operational Fields

### Installed Applications

RageAuth reads Add/Remove Programs entries from the 64-bit machine, 32-bit
machine, and current-user uninstall registry views. Each reported entry
contains only display name, display version, publisher, and scope. It does not
collect install paths, uninstall commands, package contents, or license data.

Windows has no supported API that guarantees a list of every installed
program. Portable programs, some Store packages, hidden components, and other
installation systems may be absent. The snapshot includes discovered count,
reported count, and a truncation flag. It reports at most 512 entries.

### Network

Only active non-loopback adapters are reported. Fields are connection type
(`wifi`, `ethernet`, or `other`), Windows friendly name, operational state, and
up to 16 configured DNS server addresses per adapter.

The collector does not report SSID, Wi-Fi credentials, MAC address, local IP
address, DNS suffix, routes, packet contents, or network history.

### Windows Time

The snapshot reports Windows Time service query state, service state,
configured source type, whether a manual peer exists, and a conservative
`configured_and_running` value. It does not send the configured NTP hostname.
This is configuration telemetry, not trusted proof that the clock is currently
accurate. Protocol replay protection continues to use server time.

### Displays

The snapshot reports active monitor count, Windows display device name,
resolution, color depth, refresh rate when available, and primary-monitor
state. It does not collect screen contents or monitor EDID serial numbers.

## Explicit Exclusions

The collector does not read or transmit:

- Files, file names, documents, screenshots, clipboard data, or keystrokes
- Credentials, browser history, cookies, saved passwords, or authentication tokens
- Running processes, command lines, window titles, or process memory
- Wi-Fi SSIDs or passwords, MAC addresses, local IPs, or packet captures
- Installed-application paths, uninstall commands, or application data
- User account names, email addresses, or contact data

## SDK Enablement

Guarded production build:

```powershell
$env:RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION = "privacy-notice-2026-07"

.\scripts\build-production.ps1 `
  -EnableHardwareInventory `
  -EnableExtendedDeviceTelemetry
```

Equivalent CMake switches:

```powershell
-DRAGEAUTH_ENABLE_HARDWARE_INVENTORY=ON `
-DRAGEAUTH_ENABLE_EXTENDED_DEVICE_TELEMETRY=ON `
-DRAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION=privacy-notice-2026-07
```

Direct callback:

```cpp
config.hardware_inventory_provider = [] {
    return rageauth_hardware_inventory::collect(
        "privacy-notice-2026-07",
        rageauth_hardware_inventory::CollectionOptions::extended()
    );
};
```

The callback runs only during license login. The snapshot is serialized inside
the existing challenge-bound AES-256-GCM pre-authentication envelope and then
sent over normal certificate-validated, SPKI-pinned HTTPS.

## Bounds And Failure Behavior

- Basic profile: at most 96 fields and 24 KiB of values.
- Extended profile: at most 896 fields and 256 KiB of values.
- Applications: at most 512 registry-reported entries.
- Active adapters: at most 32.
- Active monitors: at most 16.
- Individual value: at most 512 display characters.
- Encrypted login JSON body: at most 1.2 MiB, only on `/v2/auth/login`.
- Compressed request bodies: rejected.
- Unknown categories, sources, duplicates, noncanonical ordering, invalid
  UTF-8, display controls, and over-budget snapshots: rejected.

## Gateway Configuration

```text
V2_HARDWARE_INVENTORY_MODE=optional
V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64=<distinct random 32-byte key, base64>
V2_HARDWARE_INVENTORY_RETENTION_SECONDS=2592000
```

The retention range is one hour to 90 days. Use the shortest period that meets
a documented support purpose. The inventory key must be independent from
session, signing, API, audit, monitoring, and file-encryption keys.

Stored snapshots use AES-256-GCM. Associated data binds application ID, user
ID, possession-key ID, inventory digest, and consent version. The outer Redis
record is separately integrity authenticated. Device-binding reset deletes the
retained snapshot.

## Protected Admin View

```http
GET /admin/v2/hardware-inventory/{userId}
DELETE /admin/v2/hardware-inventory/{userId}
```

Both routes require the admin API key and signed admin request. Production also
requires the independent Ed25519 approval signature. Responses use
`Cache-Control: no-store`.

The read response includes:

```json
{
  "success": true,
  "inventory": {
    "application_id": "00000000-0000-4000-8000-000000000001",
    "user_id": "example-user",
    "device_key_id": "<64 lowercase hex>",
    "inventory_digest": "<64 lowercase hex>",
    "schema_version": 1,
    "consent_version": "privacy-notice-2026-07",
    "item_count": 4,
    "collection_profile": "extended",
    "category_counts": {
      "application": 1,
      "network": 1,
      "security": 1,
      "time_sync": 1
    },
    "attestation": {
      "assurance": "tpm2"
    },
    "first_collected_at": "2026-07-30T12:00:00.000Z",
    "last_collected_at": "2026-07-30T12:00:00.000Z",
    "retained_until": "2026-08-29T12:00:00.000Z",
    "items": [
      {
        "category": "application",
        "instance": "app_0",
        "name": "summary",
        "value": "name=Example Tool | version=1.2.3 | publisher=Example | scope=machine_x64",
        "identifier": false,
        "source": "uninstall_registry"
      },
      {
        "category": "network",
        "instance": "adapter_0",
        "name": "connection_type",
        "value": "ethernet",
        "identifier": false,
        "source": "ip_helper"
      },
      {
        "category": "security",
        "instance": "platform",
        "name": "tpm_2_0_available",
        "value": "true",
        "identifier": false,
        "source": "tbs"
      },
      {
        "category": "time_sync",
        "instance": "windows_time",
        "name": "configured_and_running",
        "value": "true",
        "identifier": false,
        "source": "service_control"
      }
    ]
  }
}
```

Every successful read records `v2_hardware_inventory_viewed`. Routine security
events contain only item count, consent version, and a shortened digest, never
raw application names, DNS servers, serials, or posture values.

## Operational Requirements

1. Publish the exact field list and retention period before collection.
2. Keep extended collection off unless the use case justifies it.
3. Restrict the independent approval key to a separate operator or service.
4. Review raw snapshots only for a documented support or security purpose.
5. Export no raw snapshot into chat, tickets, analytics, or webhooks by default.
6. Delete data when no longer needed and after device ownership changes.
7. Treat the snapshot as personal and device-identifying information.
