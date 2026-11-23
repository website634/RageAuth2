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
struct Item {
    std::string category;
    std::string instance;
    std::string name;
    std::string value;
    bool identifier = false;
    std::string source;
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
        items.size() >= MAX_BASIC_INVENTORY_ITEMS ||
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

}

inline void wipe_string(std::string& value) noexcept {
    if (!value.empty()) {
        SecureZeroMemory(value.data(), value.size());
        value.clear();
    }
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
    const auto priority = [](const Item& item) {
        if (!item.identifier) return 2;
        const auto& group = item.category;
        return (group == "system" || group == "baseboard" || group == "processor" || group == "gpu") ? 0 : 1;
    };
    std::stable_sort(items.begin(), items.end(), [&](const Item& left, const Item& right) {
        return priority(left) < priority(right);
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

inline Inventory collect(const std::string& consent_version) {
    if (!detail::is_safe_token(consent_version, 3, 64)) {
        throw std::invalid_argument("hardware inventory consent_version has an invalid format");
    }
    Inventory inventory;
    inventory.consent_version = consent_version;
    // Each collector gets its own budget before the final combined limit.
    // A large SMBIOS memory inventory cannot crowd out GPU or system data.
    const auto merge = [&](auto collector) {
        std::vector<Item> stage;
        collector(stage);
        for (auto& item : stage) inventory.items.push_back(std::move(item));
    };
    merge(detail::collect_smbios);
    merge(detail::collect_storage);
    merge(detail::collect_gpus);
    merge(detail::collect_system);
    detail::canonicalize(inventory.items);
    detail::enforce_collection_limits(inventory.items, MAX_BASIC_INVENTORY_ITEMS,
                                      MAX_BASIC_INVENTORY_VALUE_BYTES);
    return inventory;
}

}  // namespace rageauth_hardware_inventory
