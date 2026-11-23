#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ncrypt.h>
#include <tbs.h>
#include <winioctl.h>
#include <winternl.h>
#include <ntddstor.h>
#include <setupapi.h>
#include <devguid.h>
#include <wbemidl.h>

#include "rageauth_device_fingerprint.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace rageauth_hardware_inventory {

inline constexpr size_t MAX_BASIC_INVENTORY_ITEMS = 96;
inline constexpr size_t MAX_BASIC_INVENTORY_VALUE_BYTES = 24 * 1024;
inline constexpr size_t MAX_EXTENDED_INVENTORY_ITEMS = 896;
inline constexpr size_t MAX_EXTENDED_INVENTORY_VALUE_BYTES = 256 * 1024;
inline constexpr size_t MAX_INSTALLED_APPLICATIONS = 512;
inline constexpr size_t MAX_ACTIVE_NETWORK_ADAPTERS = 32;
inline constexpr size_t MAX_ACTIVE_MONITORS = 16;

struct Item {
    std::string category;
    std::string instance;
    std::string name;
    std::string value;
    bool identifier = false;
    std::string source;
};

struct CollectionOptions {
    bool include_security_posture = false;
    bool include_installed_applications = false;
    bool include_network_configuration = false;
    bool include_time_configuration = false;
    bool include_displays = false;

    static CollectionOptions extended() noexcept {
        CollectionOptions options;
        options.include_security_posture = true;
        options.include_installed_applications = true;
        options.include_network_configuration = true;
        options.include_time_configuration = true;
        options.include_displays = true;
        return options;
    }
};

struct Inventory {
    int schema_version = 1;
    std::string consent_version;
    std::vector<Item> items;

    Inventory() = default;
    Inventory(const Inventory&) = delete;
    Inventory& operator=(const Inventory&) = delete;
    Inventory(Inventory&& other) noexcept
        : schema_version(other.schema_version),
          consent_version(std::move(other.consent_version)),
          items(std::move(other.items)) {
        other.clear();
    }

    Inventory& operator=(Inventory&& other) noexcept {
        if (this != &other) {
            clear();
            schema_version = other.schema_version;
            consent_version = std::move(other.consent_version);
            items = std::move(other.items);
            other.clear();
        }
        return *this;
    }

    ~Inventory() {
        clear();
    }

    void clear() noexcept {
        wipe(consent_version);
        for (auto& item : items) {
            wipe(item.category);
            wipe(item.instance);
            wipe(item.name);
            wipe(item.value);
            wipe(item.source);
        }
        items.clear();
    }

private:
    static void wipe(std::string& value) noexcept {
        if (!value.empty()) {
            SecureZeroMemory(value.data(), value.size());
            value.clear();
        }
    }
};

namespace detail {

using rageauth_device_fingerprint::detail::RawSmbiosData;
using rageauth_device_fingerprint::detail::SmbiosHeader;
using rageauth_device_fingerprint::detail::bytes_to_hex;
using rageauth_device_fingerprint::detail::device_container_id_property;
using rageauth_device_fingerprint::detail::narrow;
using rageauth_device_fingerprint::detail::query_device_container_id;
using rageauth_device_fingerprint::detail::query_device_instance_id;
using rageauth_device_fingerprint::detail::query_device_property;
using rageauth_device_fingerprint::detail::smbios_string;

inline bool is_safe_token(
    const std::string& value,
    size_t minimum,
    size_t maximum
) {
    if (
        value.size() < minimum ||
        value.size() > maximum ||
        !(
            (value.front() >= '0' && value.front() <= '9') ||
            (value.front() >= 'A' && value.front() <= 'Z') ||
            (value.front() >= 'a' && value.front() <= 'z')
        )
    ) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return (
            (ch >= '0' && ch <= '9') ||
            (ch >= 'A' && ch <= 'Z') ||
            (ch >= 'a' && ch <= 'z') ||
            ch == '.' ||
            ch == '_' ||
            ch == '-'
        );
    });
}

inline std::string clean_value(const std::string& input) {
    std::string value;
    value.reserve(std::min<size_t>(input.size(), 512));
    bool pending_space = false;
    for (unsigned char ch : input) {
        if (value.size() >= 512) {
            break;
        }
        if (ch >= 0x21 && ch <= 0x7e) {
            if (pending_space && !value.empty()) {
                value.push_back(' ');
            }
            value.push_back(static_cast<char>(ch));
            pending_space = false;
        } else if (ch == ' ' || ch == '\t') {
            pending_space = !value.empty();
        } else if (ch >= 0x80) {
            if (pending_space && !value.empty()) {
                value.push_back(' ');
            }
            value.push_back('?');
            pending_space = false;
        }
    }
    while (!value.empty() && value.back() == ' ') {
        value.pop_back();
    }
    return value;
}

inline bool is_placeholder_identifier(const std::string& value) {
    return rageauth_device_fingerprint::detail::is_placeholder(
        rageauth_device_fingerprint::detail::normalize_identifier(value)
    );
}

inline void add_item(
    std::vector<Item>& items,
    const std::string& category,
    const std::string& instance,
    const std::string& name,
    const std::string& raw_value,
    bool identifier,
    const std::string& source
) {
    if (
        items.size() >= MAX_EXTENDED_INVENTORY_ITEMS ||
        !is_safe_token(category, 1, 48) ||
        !is_safe_token(instance, 1, 64) ||
        !is_safe_token(name, 1, 48) ||
        !is_safe_token(source, 1, 32)
    ) {
        return;
    }
    std::string value = clean_value(raw_value);
    if (
        value.empty() ||
        (identifier && is_placeholder_identifier(value))
    ) {
        if (!value.empty()) {
            SecureZeroMemory(value.data(), value.size());
        }
        return;
    }
    items.push_back({
        category,
        instance,
        name,
        std::move(value),
        identifier,
        source
    });
}

template <typename T>
inline T read_unaligned(const unsigned char* value) {
    T output{};
    std::memcpy(&output, value, sizeof(output));
    return output;
}

inline std::string decimal(uint64_t value) {
    return std::to_string(value);
}

inline std::string indexed_instance(
    const char* prefix,
    size_t index
) {
    return std::string(prefix) + "_" + std::to_string(index);
}

inline std::vector<unsigned char> read_smbios_table() {
    constexpr UINT maximum_table_bytes = 16 * 1024 * 1024;
    constexpr DWORD provider =
        (static_cast<DWORD>('R') << 24) |
        (static_cast<DWORD>('S') << 16) |
        (static_cast<DWORD>('M') << 8) |
        static_cast<DWORD>('B');
    const UINT required = GetSystemFirmwareTable(
        provider,
        0,
        nullptr,
        0
    );
    if (
        required < sizeof(RawSmbiosData) ||
        required > maximum_table_bytes
    ) {
        return {};
    }
    std::vector<unsigned char> buffer(required);
    if (
        GetSystemFirmwareTable(
            provider,
            0,
            buffer.data(),
            required
        ) != required
    ) {
        SecureZeroMemory(buffer.data(), buffer.size());
        return {};
    }
    return buffer;
}

inline void collect_smbios(std::vector<Item>& items) {
    auto buffer = read_smbios_table();
    if (buffer.empty()) {
        return;
    }
    const auto* raw =
        reinterpret_cast<const RawSmbiosData*>(buffer.data());
    const size_t raw_header_size = offsetof(
        RawSmbiosData,
        table_data
    );
    if (
        raw->length == 0 ||
        raw_header_size + raw->length > buffer.size()
    ) {
        SecureZeroMemory(buffer.data(), buffer.size());
        return;
    }

    const unsigned char* table = raw->table_data;
    const size_t table_size = raw->length;
    size_t offset = 0;
    size_t processor_index = 0;
    size_t memory_index = 0;
    size_t battery_index = 0;
    while (offset + sizeof(SmbiosHeader) <= table_size) {
        const auto* header =
            reinterpret_cast<const SmbiosHeader*>(table + offset);
        if (
            header->length < sizeof(SmbiosHeader) ||
            offset + header->length > table_size
        ) {
            break;
        }
        size_t end = offset + header->length;
        while (
            end + 1 < table_size &&
            !(table[end] == 0 && table[end + 1] == 0)
        ) {
            ++end;
        }
        if (end + 1 >= table_size) {
            break;
        }
        const size_t structure_size = end + 2 - offset;
        const unsigned char* structure = table + offset;

        if (header->type == 0 && header->length >= 0x09) {
            add_item(
                items,
                "bios",
                "bios",
                "vendor",
                smbios_string(
                    structure,
                    structure_size,
                    structure[4]
                ),
                false,
                "smbios"
            );
            add_item(
                items,
                "bios",
                "bios",
                "version",
                smbios_string(
                    structure,
                    structure_size,
                    structure[5]
                ),
                false,
                "smbios"
            );
            add_item(
                items,
                "bios",
                "bios",
                "release_date",
                smbios_string(
                    structure,
                    structure_size,
                    structure[8]
                ),
                false,
                "smbios"
            );
        } else if (header->type == 1 && header->length >= 0x19) {
            add_item(items, "system", "system", "manufacturer",
                smbios_string(structure, structure_size, structure[4]),
                false, "smbios");
            add_item(items, "system", "system", "product_name",
                smbios_string(structure, structure_size, structure[5]),
                false, "smbios");
            add_item(items, "system", "system", "version",
                smbios_string(structure, structure_size, structure[6]),
                false, "smbios");
            add_item(items, "system", "system", "serial_number",
                smbios_string(structure, structure_size, structure[7]),
                true, "smbios");
            const unsigned char* uuid = structure + 8;
            const bool all_zero = std::all_of(
                uuid,
                uuid + 16,
                [](unsigned char value) { return value == 0; }
            );
            const bool all_ff = std::all_of(
                uuid,
                uuid + 16,
                [](unsigned char value) { return value == 0xff; }
            );
            if (!all_zero && !all_ff) {
                add_item(
                    items,
                    "system",
                    "system",
                    "smbios_uuid",
                    bytes_to_hex(uuid, 16),
                    true,
                    "smbios"
                );
            }
            if (header->length >= 0x1b) {
                add_item(items, "system", "system", "sku",
                    smbios_string(
                        structure,
                        structure_size,
                        structure[0x19]
                    ),
                    false, "smbios");
                add_item(items, "system", "system", "family",
                    smbios_string(
                        structure,
                        structure_size,
                        structure[0x1a]
                    ),
                    false, "smbios");
            }
        } else if (header->type == 2 && header->length >= 0x09) {
            add_item(items, "baseboard", "board_0", "manufacturer",
                smbios_string(structure, structure_size, structure[4]),
                false, "smbios");
            add_item(items, "baseboard", "board_0", "product_name",
                smbios_string(structure, structure_size, structure[5]),
                false, "smbios");
            add_item(items, "baseboard", "board_0", "version",
                smbios_string(structure, structure_size, structure[6]),
                false, "smbios");
            add_item(items, "baseboard", "board_0", "serial_number",
                smbios_string(structure, structure_size, structure[7]),
                true, "smbios");
            add_item(items, "baseboard", "board_0", "asset_tag",
                smbios_string(structure, structure_size, structure[8]),
                true, "smbios");
        } else if (header->type == 3 && header->length >= 0x09) {
            add_item(items, "chassis", "chassis_0", "manufacturer",
                smbios_string(structure, structure_size, structure[4]),
                false, "smbios");
            add_item(items, "chassis", "chassis_0", "version",
                smbios_string(structure, structure_size, structure[6]),
                false, "smbios");
            add_item(items, "chassis", "chassis_0", "serial_number",
                smbios_string(structure, structure_size, structure[7]),
                true, "smbios");
            add_item(items, "chassis", "chassis_0", "asset_tag",
                smbios_string(structure, structure_size, structure[8]),
                true, "smbios");
        } else if (header->type == 4 && header->length >= 0x1a) {
            const std::string instance = indexed_instance(
                "cpu",
                processor_index++
            );
            add_item(items, "processor", instance, "socket",
                smbios_string(structure, structure_size, structure[4]),
                false, "smbios");
            add_item(items, "processor", instance, "manufacturer",
                smbios_string(structure, structure_size, structure[7]),
                false, "smbios");
            add_item(items, "processor", instance, "processor_id",
                bytes_to_hex(structure + 8, 8),
                true, "smbios");
            add_item(items, "processor", instance, "version",
                smbios_string(structure, structure_size, structure[0x10]),
                false, "smbios");
            if (header->length >= 0x23) {
                add_item(items, "processor", instance, "serial_number",
                    smbios_string(
                        structure,
                        structure_size,
                        structure[0x20]
                    ),
                    true, "smbios");
                add_item(items, "processor", instance, "asset_tag",
                    smbios_string(
                        structure,
                        structure_size,
                        structure[0x21]
                    ),
                    true, "smbios");
                add_item(items, "processor", instance, "part_number",
                    smbios_string(
                        structure,
                        structure_size,
                        structure[0x22]
                    ),
                    true, "smbios");
            }
            if (header->length >= 0x26) {
                add_item(items, "processor", instance, "core_count",
                    decimal(structure[0x23]), false, "smbios");
                add_item(items, "processor", instance, "thread_count",
                    decimal(structure[0x25]), false, "smbios");
            }
        } else if (header->type == 17 && header->length >= 0x1b) {
            const std::string instance = indexed_instance(
                "dimm",
                memory_index++
            );
            add_item(items, "memory", instance, "device_locator",
                smbios_string(structure, structure_size, structure[0x10]),
                false, "smbios");
            add_item(items, "memory", instance, "bank_locator",
                smbios_string(structure, structure_size, structure[0x11]),
                false, "smbios");
            add_item(items, "memory", instance, "manufacturer",
                smbios_string(structure, structure_size, structure[0x17]),
                false, "smbios");
            add_item(items, "memory", instance, "serial_number",
                smbios_string(structure, structure_size, structure[0x18]),
                true, "smbios");
            add_item(items, "memory", instance, "asset_tag",
                smbios_string(structure, structure_size, structure[0x19]),
                true, "smbios");
            add_item(items, "memory", instance, "part_number",
                smbios_string(structure, structure_size, structure[0x1a]),
                true, "smbios");
            const uint16_t size = read_unaligned<uint16_t>(
                structure + 0x0c
            );
            if (size != 0 && size != 0xffff) {
                uint64_t size_bytes = 0;
                if (size == 0x7fff && header->length >= 0x20) {
                    size_bytes =
                        static_cast<uint64_t>(
                            read_unaligned<uint32_t>(structure + 0x1c)
                        ) *
                        1024ULL *
                        1024ULL;
                } else if ((size & 0x8000U) != 0) {
                    size_bytes =
                        static_cast<uint64_t>(size & 0x7fffU) *
                        1024ULL;
                } else {
                    size_bytes =
                        static_cast<uint64_t>(size) *
                        1024ULL *
                        1024ULL;
                }
                if (size_bytes > 0) {
                    add_item(items, "memory", instance, "capacity_bytes",
                        decimal(size_bytes), false, "smbios");
                }
            }
            const uint16_t speed = read_unaligned<uint16_t>(
                structure + 0x15
            );
            if (speed > 0 && speed != 0xffff) {
                add_item(items, "memory", instance, "speed_mts",
                    decimal(speed), false, "smbios");
            }
        } else if (header->type == 22 && header->length >= 0x0a) {
            const std::string instance = indexed_instance(
                "battery",
                battery_index++
            );
            add_item(items, "system", instance, "battery_location",
                smbios_string(structure, structure_size, structure[4]),
                false, "smbios");
            add_item(items, "system", instance, "battery_manufacturer",
                smbios_string(structure, structure_size, structure[5]),
                false, "smbios");
            add_item(items, "system", instance, "battery_serial_number",
                smbios_string(structure, structure_size, structure[7]),
                true, "smbios");
            add_item(items, "system", instance, "battery_device_name",
                smbios_string(structure, structure_size, structure[8]),
                false, "smbios");
        }

        offset = end + 2;
        if (
            header->type == 127 ||
            items.size() >= MAX_BASIC_INVENTORY_ITEMS
        ) {
            break;
        }
    }
    SecureZeroMemory(buffer.data(), buffer.size());
}

inline std::string descriptor_string(
    const std::vector<unsigned char>& buffer,
    DWORD offset
) {
    if (offset == 0 || offset >= buffer.size()) {
        return "";
    }
    const char* begin = reinterpret_cast<const char*>(
        buffer.data() + offset
    );
    const size_t remaining = buffer.size() - offset;
    const void* terminator = std::memchr(begin, '\0', remaining);
    if (!terminator) {
        return "";
    }
    return std::string(
        begin,
        static_cast<const char*>(terminator) - begin
    );
}

inline void collect_storage(std::vector<Item>& items) {
    for (
        unsigned int index = 0;
        index < 32 && items.size() < MAX_BASIC_INVENTORY_ITEMS;
        ++index
    ) {
        const std::wstring path =
            L"\\\\.\\PhysicalDrive" + std::to_wstring(index);
        HANDLE device = CreateFileW(
            path.c_str(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );
        if (device == INVALID_HANDLE_VALUE) {
            continue;
        }
        const std::string instance = indexed_instance("disk", index);
        STORAGE_PROPERTY_QUERY query{};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;
        std::vector<unsigned char> buffer(64 * 1024, 0);
        DWORD returned = 0;
        if (
            DeviceIoControl(
                device,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query,
                sizeof(query),
                buffer.data(),
                static_cast<DWORD>(buffer.size()),
                &returned,
                nullptr
            ) &&
            returned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)
        ) {
            buffer.resize(returned);
            const auto* descriptor =
                reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(
                    buffer.data()
                );
            if (
                descriptor->Size >= sizeof(STORAGE_DEVICE_DESCRIPTOR) &&
                descriptor->Size <= returned
            ) {
                add_item(items, "storage", instance, "vendor",
                    descriptor_string(
                        buffer,
                        descriptor->VendorIdOffset
                    ),
                    false, "storage_api");
                add_item(items, "storage", instance, "model",
                    descriptor_string(
                        buffer,
                        descriptor->ProductIdOffset
                    ),
                    false, "storage_api");
                add_item(items, "storage", instance, "firmware_revision",
                    descriptor_string(
                        buffer,
                        descriptor->ProductRevisionOffset
                    ),
                    false, "storage_api");
                add_item(items, "storage", instance, "serial_number",
                    descriptor_string(
                        buffer,
                        descriptor->SerialNumberOffset
                    ),
                    true, "storage_api");
                add_item(items, "storage", instance, "bus_type",
                    decimal(descriptor->BusType),
                    false, "storage_api");
            }
        }
        GET_LENGTH_INFORMATION length{};
        returned = 0;
        if (
            DeviceIoControl(
                device,
                IOCTL_DISK_GET_LENGTH_INFO,
                nullptr,
                0,
                &length,
                sizeof(length),
                &returned,
                nullptr
            ) &&
            returned == sizeof(length) &&
            length.Length.QuadPart > 0
        ) {
            add_item(
                items,
                "storage",
                instance,
                "capacity_bytes",
                decimal(
                    static_cast<uint64_t>(length.Length.QuadPart)
                ),
                false,
                "storage_api"
            );
        }
        SecureZeroMemory(buffer.data(), buffer.size());
        CloseHandle(device);
    }
}

inline void collect_gpus(std::vector<Item>& items) {
    rageauth_device_fingerprint::detail::DeviceInfoSetScope device_scope;
    device_scope.handle = SetupDiGetClassDevsW(
        &GUID_DEVCLASS_DISPLAY,
        nullptr,
        nullptr,
        DIGCF_PRESENT
    );
    if (device_scope.handle == INVALID_HANDLE_VALUE) {
        return;
    }
    for (
        DWORD index = 0;
        items.size() < MAX_BASIC_INVENTORY_ITEMS;
        ++index
    ) {
        SP_DEVINFO_DATA device{};
        device.cbSize = sizeof(device);
        if (
            !SetupDiEnumDeviceInfo(
                device_scope.handle,
                index,
                &device
            )
        ) {
            if (GetLastError() == ERROR_NO_MORE_ITEMS) {
                break;
            }
            continue;
        }
        const std::string instance = indexed_instance("gpu", index);
        const std::string instance_id = narrow(
            query_device_instance_id(device_scope.handle, device)
        );
        const std::string hardware_id = narrow(
            query_device_property(
                device_scope.handle,
                device,
                SPDRP_HARDWAREID
            )
        );
        const std::string description = narrow(
            query_device_property(
                device_scope.handle,
                device,
                SPDRP_DEVICEDESC
            )
        );
        const std::string combined =
            rageauth_device_fingerprint::detail::normalize_identifier(
                instance_id + "|" + hardware_id + "|" + description
            );
        if (
            rageauth_device_fingerprint::detail::is_virtual_display(
                combined
            )
        ) {
            continue;
        }
        add_item(items, "gpu", instance, "description",
            description, false, "setupapi");
        add_item(items, "gpu", instance, "hardware_id",
            hardware_id, true, "setupapi");
        add_item(items, "gpu", instance, "instance_id",
            instance_id, true, "setupapi");
        add_item(items, "gpu", instance, "container_id",
            query_device_container_id(device_scope.handle, device),
            true, "setupapi");
    }
    const auto vendor_uuids =
        rageauth_device_fingerprint::detail::read_nvidia_gpu_uuids();
    for (
        size_t index = 0;
        index < vendor_uuids.size() &&
            items.size() < MAX_BASIC_INVENTORY_ITEMS;
        ++index
    ) {
        add_item(
            items,
            "gpu",
            "nvidia_" + std::to_string(index),
            "vendor_uuid",
            vendor_uuids[index],
            true,
            "vendor_api"
        );
    }
}

inline std::string read_registry_string_value(
    HKEY key,
    const wchar_t* name
) {
    std::array<wchar_t, 1024> buffer{};
    DWORD type = 0;
    DWORD bytes = static_cast<DWORD>(
        buffer.size() * sizeof(wchar_t)
    );
    const LSTATUS status = RegQueryValueExW(
        key,
        name,
        nullptr,
        &type,
        reinterpret_cast<LPBYTE>(buffer.data()),
        &bytes
    );
    if (
        status != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) ||
        bytes < sizeof(wchar_t) ||
        bytes > buffer.size() * sizeof(wchar_t)
    ) {
        return "";
    }
    const size_t count = bytes / sizeof(wchar_t);
    const auto terminator = std::find(
        buffer.begin(),
        buffer.begin() + static_cast<std::ptrdiff_t>(count),
        L'\0'
    );
    return terminator ==
            buffer.begin() + static_cast<std::ptrdiff_t>(count)
        ? ""
        : narrow(std::wstring(buffer.begin(), terminator));
}

inline std::string read_registry_string(
    HKEY root,
    const wchar_t* path,
    const wchar_t* name,
    REGSAM view = KEY_WOW64_64KEY
) {
    HKEY key = nullptr;
    if (
        RegOpenKeyExW(
            root,
            path,
            0,
            KEY_READ | view,
            &key
        ) != ERROR_SUCCESS
    ) {
        return "";
    }
    const std::string value = read_registry_string_value(key, name);
    RegCloseKey(key);
    return value;
}

inline bool read_registry_dword_value(
    HKEY key,
    const wchar_t* name,
    DWORD& value
) {
    DWORD type = 0;
    DWORD bytes = sizeof(value);
    const LSTATUS status = RegQueryValueExW(
        key,
        name,
        nullptr,
        &type,
        reinterpret_cast<LPBYTE>(&value),
        &bytes
    );
    return (
        status == ERROR_SUCCESS &&
        type == REG_DWORD &&
        bytes == sizeof(value)
    );
}

inline bool read_registry_dword(
    HKEY root,
    const wchar_t* path,
    const wchar_t* name,
    DWORD& value,
    REGSAM view = KEY_WOW64_64KEY
) {
    HKEY key = nullptr;
    if (
        RegOpenKeyExW(
            root,
            path,
            0,
            KEY_READ | view,
            &key
        ) != ERROR_SUCCESS
    ) {
        return false;
    }
    const bool found = read_registry_dword_value(key, name, value);
    RegCloseKey(key);
    return found;
}

inline void collect_system(std::vector<Item>& items) {
    constexpr const wchar_t* version_path =
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    add_item(items, "operating_system", "windows", "product_name",
        read_registry_string(
            HKEY_LOCAL_MACHINE,
            version_path,
            L"ProductName"
        ),
        false, "registry");
    add_item(items, "operating_system", "windows", "display_version",
        read_registry_string(
            HKEY_LOCAL_MACHINE,
            version_path,
            L"DisplayVersion"
        ),
        false, "registry");
    add_item(items, "operating_system", "windows", "build_number",
        read_registry_string(
            HKEY_LOCAL_MACHINE,
            version_path,
            L"CurrentBuildNumber"
        ),
        false, "registry");

    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    add_item(items, "operating_system", "windows", "architecture",
        decimal(system.wProcessorArchitecture),
        false, "system_api");
    add_item(items, "processor", "system", "logical_processors",
        decimal(system.dwNumberOfProcessors),
        false, "system_api");
    add_item(items, "operating_system", "windows", "page_size_bytes",
        decimal(system.dwPageSize),
        false, "system_api");

    MEMORYSTATUSEX memory{};
    memory.dwLength = sizeof(memory);
    if (GlobalMemoryStatusEx(&memory)) {
        add_item(items, "memory", "system", "total_physical_bytes",
            decimal(memory.ullTotalPhys),
            false, "system_api");
    }

    DWORD secure_boot = 0;
    if (
        read_registry_dword(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
            L"UEFISecureBootEnabled",
            secure_boot
        )
    ) {
        add_item(items, "security", "platform", "secure_boot_configured",
            secure_boot == 1 ? "true" : "false",
            false, "security_api");
    }
    DWORD hvci = 0;
    if (
        read_registry_dword(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            L"Enabled",
            hvci
        )
    ) {
        add_item(items, "security", "platform", "hvci_configured",
            hvci == 1 ? "true" : "false",
            false, "security_api");
    }
    NCRYPT_PROV_HANDLE provider = 0;
    const SECURITY_STATUS tpm_status = NCryptOpenStorageProvider(
        &provider,
        MS_PLATFORM_CRYPTO_PROVIDER,
        0
    );
    if (tpm_status == ERROR_SUCCESS && provider != 0) {
        add_item(items, "security", "platform", "tpm_provider_available",
            "true", false, "security_api");
        NCryptFreeObject(provider);
    } else {
        add_item(items, "security", "platform", "tpm_provider_available",
            "false", false, "security_api");
    }
}

inline const char* boolean_text(bool value) noexcept {
    return value ? "true" : "false";
}

inline void collect_code_integrity(std::vector<Item>& items) {
    SYSTEM_CODEINTEGRITY_INFORMATION information{};
    information.Length = sizeof(information);
    const NTSTATUS status = NtQuerySystemInformation(
        SystemCodeIntegrityInformation,
        &information,
        sizeof(information),
        nullptr
    );
    if (status < 0) {
        add_item(
            items,
            "security",
            "platform",
            "code_integrity_query_available",
            "false",
            false,
            "code_integrity_api"
        );
        return;
    }

    const ULONG flags = information.CodeIntegrityOptions;
    add_item(items, "security", "platform", "code_integrity_query_available",
        "true", false, "code_integrity_api");
    add_item(items, "security", "platform", "code_integrity_enabled",
        boolean_text((flags & CODEINTEGRITY_OPTION_ENABLED) != 0),
        false, "code_integrity_api");
    add_item(items, "security", "platform", "test_signing_enabled",
        boolean_text((flags & CODEINTEGRITY_OPTION_TESTSIGN) != 0),
        false, "code_integrity_api");
    add_item(items, "security", "platform", "test_build",
        boolean_text((flags & CODEINTEGRITY_OPTION_TEST_BUILD) != 0),
        false, "code_integrity_api");
    add_item(items, "security", "platform", "kernel_debug_mode_enabled",
        boolean_text((flags & CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED) != 0),
        false, "code_integrity_api");
    add_item(items, "security", "platform", "hvci_kernel_mode_enabled",
        boolean_text((flags & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0),
        false, "code_integrity_api");
    add_item(items, "security", "platform", "hvci_audit_mode",
        boolean_text(
            (flags & CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED) != 0
        ),
        false, "code_integrity_api");
    add_item(items, "security", "platform", "hvci_strict_mode",
        boolean_text(
            (flags & CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED) != 0
        ),
        false, "code_integrity_api");
}

inline const char* tpm_version_text(UINT32 version) noexcept {
    switch (version) {
        case TPM_VERSION_12:
            return "1.2";
        case TPM_VERSION_20:
            return "2.0";
        default:
            return "unknown";
    }
}

inline const char* tpm_interface_text(UINT32 interface_type) noexcept {
    switch (interface_type) {
        case TPM_IFTYPE_1:
            return "io_or_mmio";
        case TPM_IFTYPE_TRUSTZONE:
            return "trustzone";
        case TPM_IFTYPE_HW:
            return "hardware";
        case TPM_IFTYPE_EMULATOR:
            return "emulator";
        case TPM_IFTYPE_SPB:
            return "spb";
        default:
            return "unknown";
    }
}

inline void collect_tpm_and_measured_boot(std::vector<Item>& items) {
    TPM_DEVICE_INFO information{};
    const TBS_RESULT device_status = Tbsi_GetDeviceInfo(
        sizeof(information),
        &information
    );
    const bool tpm_available = device_status == TBS_SUCCESS;
    const bool tpm_not_found =
        device_status ==
        static_cast<TBS_RESULT>(TBS_E_TPM_NOT_FOUND);
    add_item(items, "security", "platform", "tpm_available",
        tpm_available ? "true" : (tpm_not_found ? "false" : "unknown"),
        false, "tbs");
    add_item(items, "security", "platform", "tpm_2_0_available",
        tpm_available
            ? boolean_text(information.tpmVersion == TPM_VERSION_20)
            : (tpm_not_found ? "false" : "unknown"),
        false, "tbs");
    if (tpm_available) {
        add_item(items, "security", "platform", "tpm_version",
            tpm_version_text(information.tpmVersion), false, "tbs");
        add_item(items, "security", "platform", "tpm_interface",
            tpm_interface_text(information.tpmInterfaceType), false, "tbs");
    }

    UINT32 log_size = 0;
    const TBS_RESULT log_status = Tbsi_Get_TCG_Log_Ex(
        TBS_TCGLOG_SRTM_CURRENT,
        nullptr,
        &log_size
    );
    const bool measured_boot_log_available =
        log_size > 0 &&
        (
            log_status == TBS_SUCCESS ||
            log_status ==
                static_cast<TBS_RESULT>(TBS_E_INSUFFICIENT_BUFFER)
        );
    const bool measured_boot_log_absent =
        log_status ==
            static_cast<TBS_RESULT>(TBS_E_NO_EVENT_LOG) ||
        log_status ==
            static_cast<TBS_RESULT>(TBS_E_TPM_NOT_FOUND);
    add_item(items, "security", "platform", "measured_boot_log_available",
        measured_boot_log_available
            ? "true"
            : (measured_boot_log_absent ? "false" : "unknown"),
        false, "tbs");
}

struct ComInitialization {
    HRESULT status = E_FAIL;
    bool uninitialize = false;

    ComInitialization() {
        status = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        uninitialize = SUCCEEDED(status);
    }

    ~ComInitialization() {
        if (uninitialize) {
            CoUninitialize();
        }
    }

    bool usable() const noexcept {
        return SUCCEEDED(status) || status == RPC_E_CHANGED_MODE;
    }
};

struct BstrScope {
    BSTR value = nullptr;

    explicit BstrScope(const wchar_t* text)
        : value(SysAllocString(text)) {}

    ~BstrScope() {
        if (value) {
            SysFreeString(value);
        }
    }

    BstrScope(const BstrScope&) = delete;
    BstrScope& operator=(const BstrScope&) = delete;
};

template <typename T>
struct ComPointer {
    T* value = nullptr;

    ~ComPointer() {
        if (value) {
            value->Release();
        }
    }

    T** put() noexcept {
        return &value;
    }

    T* operator->() const noexcept {
        return value;
    }

    explicit operator bool() const noexcept {
        return value != nullptr;
    }

    ComPointer() = default;
    ComPointer(const ComPointer&) = delete;
    ComPointer& operator=(const ComPointer&) = delete;
};

inline std::vector<uint32_t> wmi_uint32_values(
    IWbemClassObject* object,
    const wchar_t* property
) {
    std::vector<uint32_t> values;
    VARIANT variant;
    VariantInit(&variant);
    if (
        !object ||
        FAILED(object->Get(property, 0, &variant, nullptr, nullptr))
    ) {
        VariantClear(&variant);
        return values;
    }

    const VARTYPE base_type =
        static_cast<VARTYPE>(variant.vt & VT_TYPEMASK);
    if ((variant.vt & VT_ARRAY) != 0 && variant.parray) {
        LONG lower = 0;
        LONG upper = -1;
        if (
            SUCCEEDED(SafeArrayGetLBound(variant.parray, 1, &lower)) &&
            SUCCEEDED(SafeArrayGetUBound(variant.parray, 1, &upper)) &&
            upper >= lower &&
            upper - lower < 64
        ) {
            for (LONG index = lower; index <= upper; ++index) {
                if (base_type == VT_UI4) {
                    ULONG value = 0;
                    if (
                        SUCCEEDED(
                            SafeArrayGetElement(
                                variant.parray,
                                &index,
                                &value
                            )
                        )
                    ) {
                        values.push_back(value);
                    }
                } else if (base_type == VT_I4) {
                    LONG value = 0;
                    if (
                        SUCCEEDED(
                            SafeArrayGetElement(
                                variant.parray,
                                &index,
                                &value
                            )
                        ) &&
                        value >= 0
                    ) {
                        values.push_back(static_cast<uint32_t>(value));
                    }
                }
            }
        }
    } else if (variant.vt == VT_UI4) {
        values.push_back(variant.ulVal);
    } else if (variant.vt == VT_I4 && variant.lVal >= 0) {
        values.push_back(static_cast<uint32_t>(variant.lVal));
    }
    VariantClear(&variant);
    return values;
}

inline bool contains_value(
    const std::vector<uint32_t>& values,
    uint32_t expected
) {
    return std::find(values.begin(), values.end(), expected) != values.end();
}

struct DeviceGuardState {
    bool available = false;
    bool hvci_running = false;
};

inline DeviceGuardState collect_device_guard(std::vector<Item>& items) {
    DeviceGuardState state;
    ComInitialization com;
    if (!com.usable()) {
        add_item(items, "security", "platform", "device_guard_query_available",
            "false", false, "device_guard");
        return state;
    }

    ComPointer<IWbemLocator> locator;
    if (
        FAILED(
            CoCreateInstance(
                CLSID_WbemLocator,
                nullptr,
                CLSCTX_INPROC_SERVER,
                IID_IWbemLocator,
                reinterpret_cast<void**>(locator.put())
            )
        ) ||
        !locator
    ) {
        add_item(items, "security", "platform", "device_guard_query_available",
            "false", false, "device_guard");
        return state;
    }

    BstrScope namespace_name(
        L"ROOT\\Microsoft\\Windows\\DeviceGuard"
    );
    ComPointer<IWbemServices> services;
    if (
        !namespace_name.value ||
        FAILED(
            locator->ConnectServer(
                namespace_name.value,
                nullptr,
                nullptr,
                nullptr,
                WBEM_FLAG_CONNECT_USE_MAX_WAIT,
                nullptr,
                nullptr,
                services.put()
            )
        ) ||
        !services
    ) {
        add_item(items, "security", "platform", "device_guard_query_available",
            "false", false, "device_guard");
        return state;
    }
    if (
        FAILED(
            CoSetProxyBlanket(
                services.value,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                nullptr,
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                nullptr,
                EOAC_NONE
            )
        )
    ) {
        add_item(items, "security", "platform", "device_guard_query_available",
            "false", false, "device_guard");
        return state;
    }

    BstrScope language(L"WQL");
    BstrScope query(
        L"SELECT AvailableSecurityProperties,"
        L"SecurityServicesConfigured,SecurityServicesRunning,"
        L"VirtualizationBasedSecurityStatus,"
        L"CodeIntegrityPolicyEnforcementStatus,"
        L"UsermodeCodeIntegrityPolicyEnforcementStatus "
        L"FROM Win32_DeviceGuard"
    );
    ComPointer<IEnumWbemClassObject> enumerator;
    if (
        !language.value ||
        !query.value ||
        FAILED(
            services->ExecQuery(
                language.value,
                query.value,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                nullptr,
                enumerator.put()
            )
        ) ||
        !enumerator
    ) {
        add_item(items, "security", "platform", "device_guard_query_available",
            "false", false, "device_guard");
        return state;
    }

    ComPointer<IWbemClassObject> object;
    ULONG returned = 0;
    if (
        FAILED(enumerator->Next(5'000, 1, object.put(), &returned)) ||
        returned != 1 ||
        !object
    ) {
        add_item(items, "security", "platform", "device_guard_query_available",
            "false", false, "device_guard");
        return state;
    }

    state.available = true;
    const auto available = wmi_uint32_values(
        object.value,
        L"AvailableSecurityProperties"
    );
    const auto configured = wmi_uint32_values(
        object.value,
        L"SecurityServicesConfigured"
    );
    const auto running = wmi_uint32_values(
        object.value,
        L"SecurityServicesRunning"
    );
    const auto vbs = wmi_uint32_values(
        object.value,
        L"VirtualizationBasedSecurityStatus"
    );
    const auto kernel_policy = wmi_uint32_values(
        object.value,
        L"CodeIntegrityPolicyEnforcementStatus"
    );
    const auto user_policy = wmi_uint32_values(
        object.value,
        L"UsermodeCodeIntegrityPolicyEnforcementStatus"
    );
    state.hvci_running = contains_value(running, 2);

    add_item(items, "security", "platform", "device_guard_query_available",
        "true", false, "device_guard");
    add_item(items, "security", "platform", "iommu_dma_protection_available",
        boolean_text(contains_value(available, 3)),
        false, "device_guard");
    add_item(items, "security", "platform", "secure_boot_capable",
        boolean_text(contains_value(available, 2)),
        false, "device_guard");
    add_item(items, "security", "platform", "hypervisor_capable",
        boolean_text(contains_value(available, 1)),
        false, "device_guard");
    add_item(items, "security", "platform", "hvci_configured_runtime",
        boolean_text(contains_value(configured, 2)),
        false, "device_guard");
    add_item(items, "security", "platform", "hvci_running",
        boolean_text(state.hvci_running),
        false, "device_guard");
    if (!vbs.empty()) {
        const char* vbs_status = vbs.front() == 2
            ? "running"
            : (vbs.front() == 1 ? "configured_not_running" : "disabled");
        add_item(items, "security", "platform", "vbs_status",
            vbs_status, false, "device_guard");
    }
    if (!kernel_policy.empty()) {
        const char* policy = kernel_policy.front() == 2
            ? "enforced"
            : (kernel_policy.front() == 1 ? "audit" : "off");
        add_item(items, "security", "platform", "kernel_ci_policy",
            policy, false, "device_guard");
    }
    if (!user_policy.empty()) {
        const char* policy = user_policy.front() == 2
            ? "enforced"
            : (user_policy.front() == 1 ? "audit" : "off");
        add_item(items, "security", "platform", "usermode_ci_policy",
            policy, false, "device_guard");
    }
    return state;
}

inline void collect_vulnerable_driver_blocklist(
    std::vector<Item>& items,
    bool hvci_running
) {
    DWORD configured = 0;
    const bool explicit_setting = read_registry_dword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        L"VulnerableDriverBlocklistEnable",
        configured
    );
    const char* explicit_state = "not_explicit";
    if (explicit_setting) {
        explicit_state = configured == 1
            ? "enabled"
            : (configured == 0 ? "disabled" : "invalid");
    }
    add_item(
        items,
        "security",
        "platform",
        "vulnerable_driver_blocklist_setting",
        explicit_state,
        false,
        "registry"
    );
    const char* effective_hint = "unknown";
    if (hvci_running) {
        effective_hint = "enabled_by_hvci";
    } else if (explicit_setting && (configured == 0 || configured == 1)) {
        effective_hint = configured == 1 ? "enabled" : "disabled";
    }
    add_item(
        items,
        "security",
        "platform",
        "vulnerable_driver_blocklist_effective_hint",
        effective_hint,
        false,
        "registry"
    );
}

inline void collect_security_posture(std::vector<Item>& items) {
    DWORD secure_boot = 0;
    const bool secure_boot_available = read_registry_dword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        L"UEFISecureBootEnabled",
        secure_boot
    );
    add_item(items, "security", "platform", "secure_boot_query_available",
        boolean_text(secure_boot_available), false, "registry");
    add_item(items, "security", "platform", "secure_boot_enabled",
        secure_boot_available
            ? boolean_text(secure_boot == 1)
            : "unknown",
        false, "registry");
    collect_code_integrity(items);
    collect_tpm_and_measured_boot(items);
    const DeviceGuardState device_guard = collect_device_guard(items);
    collect_vulnerable_driver_blocklist(
        items,
        device_guard.hvci_running
    );
}

struct InstalledApplication {
    std::string name;
    std::string version;
    std::string publisher;
    std::string scope;
};

inline void wipe_string(std::string& value) noexcept {
    if (!value.empty()) {
        SecureZeroMemory(value.data(), value.size());
        value.clear();
    }
}

inline std::string ascii_lower(std::string value) {
    std::transform(
        value.begin(),
        value.end(),
        value.begin(),
        [](unsigned char character) {
            return character >= 'A' && character <= 'Z'
                ? static_cast<char>(character + ('a' - 'A'))
                : static_cast<char>(character);
        }
    );
    return value;
}

inline void enumerate_installed_applications(
    HKEY root,
    REGSAM view,
    const char* scope,
    std::vector<InstalledApplication>& applications,
    bool& truncated
) {
    constexpr const wchar_t* uninstall_path =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    constexpr DWORD maximum_subkeys_per_view = 4'096;
    constexpr size_t maximum_buffered_applications =
        MAX_INSTALLED_APPLICATIONS * 4;
    HKEY uninstall = nullptr;
    if (
        RegOpenKeyExW(
            root,
            uninstall_path,
            0,
            KEY_READ | view,
            &uninstall
        ) != ERROR_SUCCESS
    ) {
        return;
    }

    DWORD index = 0;
    for (; index < maximum_subkeys_per_view; ++index) {
        std::array<wchar_t, 256> key_name{};
        DWORD key_name_length = static_cast<DWORD>(key_name.size());
        const LSTATUS enumerate_status = RegEnumKeyExW(
            uninstall,
            index,
            key_name.data(),
            &key_name_length,
            nullptr,
            nullptr,
            nullptr,
            nullptr
        );
        if (enumerate_status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (enumerate_status != ERROR_SUCCESS) {
            if (enumerate_status == ERROR_MORE_DATA) {
                truncated = true;
            }
            continue;
        }
        if (applications.size() >= maximum_buffered_applications) {
            truncated = true;
            break;
        }

        HKEY application_key = nullptr;
        if (
            RegOpenKeyExW(
                uninstall,
                key_name.data(),
                0,
                KEY_READ,
                &application_key
            ) != ERROR_SUCCESS
        ) {
            continue;
        }
        DWORD system_component = 0;
        const bool hidden =
            read_registry_dword_value(
                application_key,
                L"SystemComponent",
                system_component
            ) &&
            system_component == 1;
        std::string name = hidden
            ? ""
            : clean_value(
                read_registry_string_value(
                    application_key,
                    L"DisplayName"
                )
            );
        if (!name.empty()) {
            applications.push_back({
                std::move(name),
                clean_value(
                    read_registry_string_value(
                        application_key,
                        L"DisplayVersion"
                    )
                ),
                clean_value(
                    read_registry_string_value(
                        application_key,
                        L"Publisher"
                    )
                ),
                scope
            });
        }
        RegCloseKey(application_key);
    }
    if (index == maximum_subkeys_per_view) {
        truncated = true;
    }
    RegCloseKey(uninstall);
}

inline size_t inventory_value_bytes(const std::vector<Item>& items) {
    size_t total = 0;
    for (const auto& item : items) {
        if (
            item.value.size() >
            std::numeric_limits<size_t>::max() - total
        ) {
            return std::numeric_limits<size_t>::max();
        }
        total += item.value.size();
    }
    return total;
}

inline void collect_installed_applications(std::vector<Item>& items) {
    std::vector<InstalledApplication> applications;
    applications.reserve(MAX_INSTALLED_APPLICATIONS);
    bool truncated = false;
    enumerate_installed_applications(
        HKEY_LOCAL_MACHINE,
        KEY_WOW64_64KEY,
        "machine_x64",
        applications,
        truncated
    );
    enumerate_installed_applications(
        HKEY_LOCAL_MACHINE,
        KEY_WOW64_32KEY,
        "machine_x86",
        applications,
        truncated
    );
    enumerate_installed_applications(
        HKEY_CURRENT_USER,
        0,
        "user",
        applications,
        truncated
    );

    std::sort(
        applications.begin(),
        applications.end(),
        [](const InstalledApplication& left, const InstalledApplication& right) {
            return std::tie(
                left.name,
                left.version,
                left.publisher,
                left.scope
            ) < std::tie(
                right.name,
                right.version,
                right.publisher,
                right.scope
            );
        }
    );
    applications.erase(
        std::unique(
            applications.begin(),
            applications.end(),
            [](const InstalledApplication& left,
               const InstalledApplication& right) {
                return ascii_lower(left.name) == ascii_lower(right.name) &&
                    ascii_lower(left.version) ==
                        ascii_lower(right.version) &&
                    ascii_lower(left.publisher) ==
                        ascii_lower(right.publisher);
            }
        ),
        applications.end()
    );

    const size_t discovered_count = applications.size();
    const size_t candidate_count = std::min(
        discovered_count,
        MAX_INSTALLED_APPLICATIONS
    );
    size_t reported_count = 0;
    size_t value_bytes = inventory_value_bytes(items);
    for (
        size_t index = 0;
        index < candidate_count &&
        items.size() + 3 < MAX_EXTENDED_INVENTORY_ITEMS;
        ++index
    ) {
        const auto& application = applications[index];
        std::string summary = "name=" + application.name;
        if (!application.version.empty()) {
            summary += " | version=" + application.version;
        }
        if (!application.publisher.empty()) {
            summary += " | publisher=" + application.publisher;
        }
        summary += " | scope=" + application.scope;
        std::string cleaned_summary = clean_value(summary);
        wipe_string(summary);
        if (
            cleaned_summary.empty() ||
            value_bytes >
                MAX_EXTENDED_INVENTORY_VALUE_BYTES - 128 ||
            cleaned_summary.size() >
                MAX_EXTENDED_INVENTORY_VALUE_BYTES -
                    value_bytes -
                    128
        ) {
            wipe_string(cleaned_summary);
            truncated = true;
            break;
        }
        add_item(
            items,
            "application",
            indexed_instance("app", index),
            "summary",
            cleaned_summary,
            false,
            "uninstall_registry"
        );
        value_bytes += cleaned_summary.size();
        wipe_string(cleaned_summary);
        ++reported_count;
    }
    truncated =
        truncated ||
        discovered_count > candidate_count ||
        reported_count < candidate_count;
    add_item(items, "application", "summary", "discovered_count",
        decimal(discovered_count), false, "uninstall_registry");
    add_item(items, "application", "summary", "reported_count",
        decimal(reported_count), false, "uninstall_registry");
    add_item(items, "application", "summary", "truncated",
        boolean_text(truncated), false, "uninstall_registry");
    for (auto& application : applications) {
        wipe_string(application.name);
        wipe_string(application.version);
        wipe_string(application.publisher);
        wipe_string(application.scope);
    }
}

struct WinsockInitialization {
    WSADATA data{};
    bool initialized = false;

    WinsockInitialization() {
        initialized = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }

    ~WinsockInitialization() {
        if (initialized) {
            WSACleanup();
        }
    }
};

inline std::string socket_address_text(const SOCKET_ADDRESS& address) {
    if (!address.lpSockaddr || address.iSockaddrLength <= 0) {
        return "";
    }
    std::array<wchar_t, INET6_ADDRSTRLEN> buffer{};
    if (
        address.lpSockaddr->sa_family == AF_INET &&
        address.iSockaddrLength >= static_cast<int>(sizeof(sockaddr_in))
    ) {
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(
            address.lpSockaddr
        );
        return InetNtopW(
            AF_INET,
            &ipv4->sin_addr,
            buffer.data(),
            static_cast<DWORD>(buffer.size())
        )
            ? narrow(buffer.data())
            : "";
    }
    if (
        address.lpSockaddr->sa_family == AF_INET6 &&
        address.iSockaddrLength >= static_cast<int>(sizeof(sockaddr_in6))
    ) {
        const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(
            address.lpSockaddr
        );
        return InetNtopW(
            AF_INET6,
            &ipv6->sin6_addr,
            buffer.data(),
            static_cast<DWORD>(buffer.size())
        )
            ? narrow(buffer.data())
            : "";
    }
    return "";
}

inline const char* network_type(ULONG interface_type) noexcept {
    switch (interface_type) {
        case IF_TYPE_IEEE80211:
            return "wifi";
        case IF_TYPE_ETHERNET_CSMACD:
            return "ethernet";
        default:
            return "other";
    }
}

inline void collect_network_configuration(std::vector<Item>& items) {
    WinsockInitialization winsock;
    if (!winsock.initialized) {
        add_item(items, "network", "summary", "query_available",
            "false", false, "ip_helper");
        return;
    }

    constexpr ULONG flags =
        GAA_FLAG_SKIP_UNICAST |
        GAA_FLAG_SKIP_ANYCAST |
        GAA_FLAG_SKIP_MULTICAST;
    ULONG bytes = 15 * 1024;
    std::vector<unsigned char> buffer(bytes);
    ULONG status = ERROR_BUFFER_OVERFLOW;
    for (unsigned int attempt = 0; attempt < 2; ++attempt) {
        auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(
            buffer.data()
        );
        status = GetAdaptersAddresses(
            AF_UNSPEC,
            flags,
            nullptr,
            addresses,
            &bytes
        );
        if (status != ERROR_BUFFER_OVERFLOW) {
            break;
        }
        if (bytes == 0 || bytes > 512 * 1024) {
            break;
        }
        buffer.assign(bytes, 0);
    }
    if (status != NO_ERROR) {
        add_item(items, "network", "summary", "query_available",
            "false", false, "ip_helper");
        SecureZeroMemory(buffer.data(), buffer.size());
        return;
    }

    add_item(items, "network", "summary", "query_available",
        "true", false, "ip_helper");
    size_t reported = 0;
    bool truncated = false;
    auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(
        buffer.data()
    );
    for (; adapter; adapter = adapter->Next) {
        if (
            adapter->OperStatus != IfOperStatusUp ||
            adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            adapter->IfType == IF_TYPE_TUNNEL
        ) {
            continue;
        }
        if (reported >= MAX_ACTIVE_NETWORK_ADAPTERS) {
            truncated = true;
            break;
        }
        const std::string instance = indexed_instance(
            "adapter",
            reported
        );
        add_item(items, "network", instance, "connection_type",
            network_type(adapter->IfType), false, "ip_helper");
        if (adapter->FriendlyName) {
            add_item(items, "network", instance, "friendly_name",
                narrow(adapter->FriendlyName), false, "ip_helper");
        }
        add_item(items, "network", instance, "operational_status",
            "up", false, "ip_helper");

        std::vector<std::string> dns_servers;
        auto* dns = adapter->FirstDnsServerAddress;
        for (; dns && dns_servers.size() < 16; dns = dns->Next) {
            std::string address = socket_address_text(dns->Address);
            if (!address.empty()) {
                dns_servers.push_back(std::move(address));
            }
        }
        std::sort(dns_servers.begin(), dns_servers.end());
        dns_servers.erase(
            std::unique(dns_servers.begin(), dns_servers.end()),
            dns_servers.end()
        );
        if (!dns_servers.empty()) {
            std::string joined;
            for (const auto& dns_server : dns_servers) {
                if (!joined.empty()) {
                    joined += ",";
                }
                joined += dns_server;
            }
            add_item(items, "network", instance, "dns_servers",
                joined, false, "ip_helper");
            wipe_string(joined);
        }
        add_item(items, "network", instance, "dns_servers_truncated",
            boolean_text(dns != nullptr), false, "ip_helper");
        ++reported;
    }
    add_item(items, "network", "summary", "active_adapter_count",
        decimal(reported), false, "ip_helper");
    add_item(items, "network", "summary", "truncated",
        boolean_text(truncated), false, "ip_helper");
    SecureZeroMemory(buffer.data(), buffer.size());
}

inline const char* service_state_text(DWORD state) noexcept {
    switch (state) {
        case SERVICE_STOPPED:
            return "stopped";
        case SERVICE_START_PENDING:
            return "start_pending";
        case SERVICE_STOP_PENDING:
            return "stop_pending";
        case SERVICE_RUNNING:
            return "running";
        case SERVICE_CONTINUE_PENDING:
            return "continue_pending";
        case SERVICE_PAUSE_PENDING:
            return "pause_pending";
        case SERVICE_PAUSED:
            return "paused";
        default:
            return "unknown";
    }
}

inline void collect_time_configuration(std::vector<Item>& items) {
    DWORD service_state = 0;
    bool service_query_available = false;
    SC_HANDLE manager = OpenSCManagerW(
        nullptr,
        nullptr,
        SC_MANAGER_CONNECT
    );
    if (manager) {
        SC_HANDLE service = OpenServiceW(
            manager,
            L"W32Time",
            SERVICE_QUERY_STATUS
        );
        if (service) {
            SERVICE_STATUS_PROCESS status{};
            DWORD returned = 0;
            if (
                QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    reinterpret_cast<LPBYTE>(&status),
                    sizeof(status),
                    &returned
                )
            ) {
                service_query_available = true;
                service_state = status.dwCurrentState;
            }
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
    }
    add_item(items, "time_sync", "windows_time", "service_query_available",
        boolean_text(service_query_available), false, "service_control");
    if (service_query_available) {
        add_item(items, "time_sync", "windows_time", "service_state",
            service_state_text(service_state), false, "service_control");
    }

    constexpr const wchar_t* parameters =
        L"SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters";
    const std::string type = clean_value(
        read_registry_string(
            HKEY_LOCAL_MACHINE,
            parameters,
            L"Type"
        )
    );
    const std::string peers = clean_value(
        read_registry_string(
            HKEY_LOCAL_MACHINE,
            parameters,
            L"NtpServer"
        )
    );
    if (!type.empty()) {
        add_item(items, "time_sync", "windows_time", "configured_source",
            type, false, "registry");
    }
    add_item(items, "time_sync", "windows_time", "manual_peer_configured",
        boolean_text(!peers.empty()), false, "registry");
    const bool configured =
        service_query_available &&
        service_state == SERVICE_RUNNING &&
        !type.empty() &&
        ascii_lower(type) != "nosync";
    add_item(items, "time_sync", "windows_time", "configured_and_running",
        boolean_text(configured), false, "service_control");
}

struct DisplayCollectionContext {
    std::vector<Item>* items = nullptr;
    size_t reported = 0;
    bool truncated = false;
};

inline BOOL CALLBACK collect_monitor_callback(
    HMONITOR monitor,
    HDC,
    LPRECT,
    LPARAM parameter
) {
    auto* context = reinterpret_cast<DisplayCollectionContext*>(
        parameter
    );
    if (!context || !context->items) {
        return FALSE;
    }
    if (context->reported >= MAX_ACTIVE_MONITORS) {
        context->truncated = true;
        return FALSE;
    }

    MONITORINFOEXW information{};
    information.cbSize = sizeof(information);
    if (!GetMonitorInfoW(monitor, &information)) {
        return TRUE;
    }
    const std::string instance = indexed_instance(
        "monitor",
        context->reported
    );
    add_item(*context->items, "display", instance, "device_name",
        narrow(information.szDevice), false, "display_api");
    add_item(*context->items, "display", instance, "primary",
        boolean_text(
            (information.dwFlags & MONITORINFOF_PRIMARY) != 0
        ),
        false, "display_api");
    const LONG width =
        information.rcMonitor.right - information.rcMonitor.left;
    const LONG height =
        information.rcMonitor.bottom - information.rcMonitor.top;
    if (width > 0 && height > 0) {
        add_item(*context->items, "display", instance, "width_pixels",
            decimal(static_cast<uint64_t>(width)),
            false, "display_api");
        add_item(*context->items, "display", instance, "height_pixels",
            decimal(static_cast<uint64_t>(height)),
            false, "display_api");
    }

    DEVMODEW mode{};
    mode.dmSize = sizeof(mode);
    if (
        EnumDisplaySettingsW(
            information.szDevice,
            ENUM_CURRENT_SETTINGS,
            &mode
        )
    ) {
        add_item(*context->items, "display", instance, "bits_per_pixel",
            decimal(mode.dmBitsPerPel), false, "display_api");
        if (
            mode.dmDisplayFrequency > 1 &&
            mode.dmDisplayFrequency < 1'000
        ) {
            add_item(*context->items, "display", instance, "refresh_hz",
                decimal(mode.dmDisplayFrequency),
                false, "display_api");
        }
    }
    ++context->reported;
    return TRUE;
}

inline void collect_displays(std::vector<Item>& items) {
    DisplayCollectionContext context{&items, 0, false};
    const bool enumeration_completed = EnumDisplayMonitors(
        nullptr,
        nullptr,
        collect_monitor_callback,
        reinterpret_cast<LPARAM>(&context)
    ) != FALSE;
    const int system_count = GetSystemMetrics(SM_CMONITORS);
    add_item(items, "display", "summary", "query_available",
        boolean_text(enumeration_completed || context.truncated),
        false, "display_api");
    add_item(items, "display", "summary", "active_monitor_count",
        decimal(context.reported), false, "display_api");
    if (system_count >= 0) {
        add_item(items, "display", "summary", "system_monitor_count",
            decimal(static_cast<uint64_t>(system_count)),
            false, "display_api");
    }
    add_item(items, "display", "summary", "truncated",
        boolean_text(
            context.truncated ||
            (
                system_count >= 0 &&
                static_cast<size_t>(system_count) > context.reported
            )
        ),
        false, "display_api");
}

inline void canonicalize(std::vector<Item>& items) {
    std::sort(items.begin(), items.end(), [](const Item& left, const Item& right) {
        return std::tie(left.category, left.instance, left.name) <
            std::tie(right.category, right.instance, right.name);
    });
    items.erase(
        std::unique(
            items.begin(),
            items.end(),
            [](const Item& left, const Item& right) {
                return left.category == right.category &&
                    left.instance == right.instance &&
                    left.name == right.name;
            }
        ),
        items.end()
    );
}

inline void enforce_collection_limits(
    std::vector<Item>& items,
    size_t maximum_items,
    size_t maximum_value_bytes
) {
    if (
        items.size() <= maximum_items &&
        inventory_value_bytes(items) <= maximum_value_bytes
    ) {
        return;
    }

    // Keep identity evidence ahead of descriptive telemetry when space is tight.
    std::stable_partition(items.begin(), items.end(), [](const Item& item) {
        return item.identifier;
    });
    size_t retained_items = 0;
    size_t retained_bytes = 0;
    items.erase(
        std::remove_if(items.begin(), items.end(), [&](Item& item) {
            if (
                retained_items < maximum_items &&
                item.value.size() <= maximum_value_bytes - retained_bytes
            ) {
                ++retained_items;
                retained_bytes += item.value.size();
                return false;
            }
            wipe_string(item.category);
            wipe_string(item.instance);
            wipe_string(item.name);
            wipe_string(item.value);
            wipe_string(item.source);
            return true;
        }),
        items.end()
    );
    canonicalize(items);
}

}  // namespace detail

inline Inventory collect(
    const std::string& consent_version,
    const CollectionOptions& options
) {
    if (!detail::is_safe_token(consent_version, 3, 64)) {
        throw std::invalid_argument(
            "hardware inventory consent_version has an invalid format"
        );
    }
    Inventory inventory;
    inventory.consent_version = consent_version;
    detail::collect_smbios(inventory.items);
    detail::collect_storage(inventory.items);
    detail::collect_gpus(inventory.items);
    detail::collect_system(inventory.items);
    if (options.include_security_posture) {
        detail::collect_security_posture(inventory.items);
    }
    if (options.include_network_configuration) {
        detail::collect_network_configuration(inventory.items);
    }
    if (options.include_time_configuration) {
        detail::collect_time_configuration(inventory.items);
    }
    if (options.include_displays) {
        detail::collect_displays(inventory.items);
    }
    if (options.include_installed_applications) {
        detail::collect_installed_applications(inventory.items);
    }
    detail::canonicalize(inventory.items);
    const bool extended =
        options.include_security_posture ||
        options.include_installed_applications ||
        options.include_network_configuration ||
        options.include_time_configuration ||
        options.include_displays;
    const size_t maximum_items = extended
        ? MAX_EXTENDED_INVENTORY_ITEMS
        : MAX_BASIC_INVENTORY_ITEMS;
    const size_t maximum_value_bytes = extended
        ? MAX_EXTENDED_INVENTORY_VALUE_BYTES
        : MAX_BASIC_INVENTORY_VALUE_BYTES;
    detail::enforce_collection_limits(
        inventory.items,
        maximum_items,
        maximum_value_bytes
    );
    if (
        inventory.items.empty() ||
        inventory.items.size() > maximum_items ||
        detail::inventory_value_bytes(inventory.items) >
            maximum_value_bytes
    ) {
        throw std::runtime_error(
            "No bounded Windows hardware inventory is available"
        );
    }
    return inventory;
}

inline Inventory collect(const std::string& consent_version) {
    return collect(consent_version, CollectionOptions{});
}

}  // namespace rageauth_hardware_inventory
