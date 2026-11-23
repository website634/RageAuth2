#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <bcrypt.h>
#include <setupapi.h>
#include <devguid.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace rageauth_device_fingerprint {

struct RawComponent {
    std::string kind;
    std::string value;
    int stability = 0;
};

struct Component {
    std::string kind;
    std::string digest;
    int stability = 0;
};

struct Fingerprint {
    std::string version = "device-v2";
    std::string machine_id;
    std::string gpu_id;
    std::string snapshot_digest;
    std::vector<Component> components;
    bool has_firmware_anchor = false;
    bool has_physical_gpu_anchor = false;
};

struct LegacyV1Fingerprint {
    std::string machine_id;
    std::string gpu_id;
};

namespace detail {

inline constexpr DEVPROPKEY device_container_id_property{
    {
        0x8c7ed206,
        0x3f8a,
        0x4827,
        {0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c}
    },
    2
};

inline std::string narrow(const std::wstring& value) {
    if (
        value.empty() ||
        value.size() >
            static_cast<size_t>(std::numeric_limits<int>::max())
    ) {
        return "";
    }
    const int count = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value.data(),
        static_cast<int>(value.size()),
        nullptr,
        0,
        nullptr,
        nullptr
    );
    if (count <= 0) {
        return "";
    }
    std::string output(static_cast<size_t>(count), '\0');
    if (WideCharToMultiByte(
            CP_UTF8,
            WC_ERR_INVALID_CHARS,
            value.data(),
            static_cast<int>(value.size()),
            output.data(),
            count,
            nullptr,
            nullptr
        ) != count) {
        return "";
    }
    return output;
}

inline std::string sha256_hex(const std::string& value) {
    if (value.size() > std::numeric_limits<ULONG>::max()) {
        throw std::runtime_error("Hardware fingerprint input is too large");
    }
    struct AlgorithmScope {
        BCRYPT_ALG_HANDLE handle = nullptr;
        ~AlgorithmScope() noexcept {
            if (handle) {
                BCryptCloseAlgorithmProvider(handle, 0);
            }
        }
    } algorithm;
    struct HashScope {
        BCRYPT_HASH_HANDLE handle = nullptr;
        ~HashScope() noexcept {
            if (handle) {
                BCryptDestroyHash(handle);
            }
        }
    };
    DWORD object_length = 0;
    DWORD hash_length = 0;
    DWORD result_size = 0;
    std::vector<unsigned char> object;
    std::vector<unsigned char> digest;

    if (BCryptOpenAlgorithmProvider(&algorithm.handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0 ||
        BCryptGetProperty(
            algorithm.handle,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_length),
            sizeof(object_length),
            &result_size,
            0
        ) != 0 ||
        BCryptGetProperty(
            algorithm.handle,
            BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&hash_length),
            sizeof(hash_length),
            &result_size,
            0
        ) != 0 ||
        object_length == 0 ||
        object_length > 1024 * 1024 ||
        hash_length != 32) {
        throw std::runtime_error("Unable to initialize the Windows SHA-256 provider");
    }

    object.resize(object_length);
    digest.resize(hash_length);
    HashScope hash;
    const NTSTATUS status = BCryptCreateHash(
        algorithm.handle,
        &hash.handle,
        object.data(),
        object_length,
        nullptr,
        0,
        0
    );
    const NTSTATUS updateStatus = status == 0
        ? BCryptHashData(
            hash.handle,
            reinterpret_cast<PUCHAR>(const_cast<char*>(value.data())),
            static_cast<ULONG>(value.size()),
            0
        )
        : status;
    const NTSTATUS finishStatus = updateStatus == 0
        ? BCryptFinishHash(
            hash.handle,
            digest.data(),
            static_cast<ULONG>(digest.size()),
            0
        )
        : updateStatus;
    if (hash.handle) {
        BCryptDestroyHash(hash.handle);
        hash.handle = nullptr;
    }
    SecureZeroMemory(object.data(), object.size());
    if (finishStatus != 0) {
        SecureZeroMemory(digest.data(), digest.size());
        throw std::runtime_error(
            "Unable to calculate a hardware fingerprint digest"
        );
    }

    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned char byte : digest) {
        output << std::setw(2) << static_cast<unsigned int>(byte);
    }
    std::string encoded = output.str();
    SecureZeroMemory(digest.data(), digest.size());
    return encoded;
}

inline std::string normalize_identifier(const std::string& value) {
    std::string normalized;
    normalized.reserve(value.size());
    bool separator = false;
    for (unsigned char byte : value) {
        if (byte < 0x80 && std::isalnum(byte)) {
            if (separator && !normalized.empty()) {
                normalized.push_back('-');
            }
            normalized.push_back(static_cast<char>(std::toupper(byte)));
            separator = false;
        } else {
            separator = true;
        }
    }
    while (!normalized.empty() && normalized.back() == '-') {
        normalized.pop_back();
    }
    return normalized;
}

inline bool is_placeholder(const std::string& normalized) {
    if (normalized.empty()) {
        return true;
    }
    std::string compact;
    compact.reserve(normalized.size());
    for (char value : normalized) {
        if (value != '-') {
            compact.push_back(value);
        }
    }
    static const std::set<std::string> placeholders = {
        "0",
        "00",
        "00000000",
        "FFFFFFFF",
        "NONE",
        "NULL",
        "UNKNOWN",
        "DEFAULT",
        "DEFAULTSTRING",
        "NOTAPPLICABLE",
        "NOTSPECIFIED",
        "OEM",
        "OEMSERIAL",
        "SYSTEMSERIALNUMBER",
        "TOBEFILLEDBYOEM",
        "TOBEFILLEDBYOEM"
    };
    if (placeholders.count(compact) != 0) {
        return true;
    }
    const bool all_zero = std::all_of(compact.begin(), compact.end(), [](char value) {
        return value == '0';
    });
    const bool all_f = std::all_of(compact.begin(), compact.end(), [](char value) {
        return value == 'F';
    });
    return all_zero || all_f;
}

inline bool is_usable_component(const RawComponent& component) {
    const std::string normalized = normalize_identifier(component.value);
    return normalized.size() >= 4 && !is_placeholder(normalized);
}

inline int machine_anchor_rank(const std::string& kind) {
    if (kind == "tpm_device_key") {
        return 110;
    }
    if (kind == "smbios_system_uuid") {
        return 100;
    }
    if (kind == "baseboard_serial") {
        return 95;
    }
    if (kind == "system_serial") {
        return 90;
    }
    if (kind == "device_key_anchor") {
        return 85;
    }
    if (kind == "machine_guid") {
        return 60;
    }
    if (kind == "processor_id") {
        return 45;
    }
    return 0;
}

inline int gpu_anchor_rank(const std::string& kind) {
    if (kind == "gpu_vendor_uuid") {
        return 130;
    }
    if (kind == "gpu_container_id") {
        return 120;
    }
    if (kind == "gpu_hardware") {
        return 110;
    }
    if (kind == "gpu_instance") {
        return 90;
    }
    if (kind == "gpu_fallback") {
        return 30;
    }
    return 0;
}

inline bool is_known_component_kind(const std::string& kind) {
    static const std::set<std::string> known = {
        "tpm_device_key",
        "device_key_anchor",
        "smbios_system_uuid",
        "baseboard_serial",
        "system_serial",
        "machine_guid",
        "processor_id",
        "system_manufacturer",
        "system_product",
        "baseboard_manufacturer",
        "baseboard_product",
        "memory_serial",
        "memory_part",
        "gpu_hardware",
        "gpu_instance",
        "gpu_container_id",
        "gpu_vendor_uuid",
        "gpu_description",
        "gpu_fallback"
    };
    return known.find(kind) != known.end();
}

inline bool is_lower_hex_digest(const std::string& value) {
    return value.size() == 64 &&
        std::all_of(value.begin(), value.end(), [](char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        });
}

inline std::string component_digest(
    const std::string& kind,
    const std::string& value
) {
    std::string normalized_kind = normalize_identifier(kind);
    std::transform(
        normalized_kind.begin(),
        normalized_kind.end(),
        normalized_kind.begin(),
        [](char byte) {
            return byte == '-'
                ? '_'
                : static_cast<char>(
                    std::tolower(static_cast<unsigned char>(byte))
                );
        }
    );
    const std::string normalized_value = normalize_identifier(value);
    if (
        !is_known_component_kind(normalized_kind) ||
        normalized_value.size() < 4 ||
        is_placeholder(normalized_value)
    ) {
        throw std::invalid_argument("The device fingerprint component is invalid");
    }
    return sha256_hex(
        "rageauth-device-v2|component|" +
        normalized_kind +
        "|" +
        normalized_value
    );
}

inline std::vector<RawComponent> normalize_components(const std::vector<RawComponent>& input) {
    std::map<std::pair<std::string, std::string>, RawComponent> unique;
    for (const auto& component : input) {
        RawComponent normalized = component;
        normalized.kind = normalize_identifier(component.kind);
        std::transform(
            normalized.kind.begin(),
            normalized.kind.end(),
            normalized.kind.begin(),
            [](char value) { return value == '-' ? '_' : static_cast<char>(std::tolower(static_cast<unsigned char>(value))); }
        );
        normalized.value = normalize_identifier(component.value);
        normalized.stability = std::clamp(component.stability, 0, 100);
        if (!normalized.kind.empty() && is_usable_component(normalized)) {
            unique[{normalized.kind, normalized.value}] = normalized;
        }
    }

    std::vector<RawComponent> output;
    output.reserve(unique.size());
    for (const auto& entry : unique) {
        output.push_back(entry.second);
    }
    return output;
}

inline std::string select_anchor_material(
    const std::vector<RawComponent>& components,
    bool machine
) {
    int best_rank = 0;
    for (const auto& component : components) {
        best_rank = std::max(
            best_rank,
            machine ? machine_anchor_rank(component.kind) : gpu_anchor_rank(component.kind)
        );
    }
    if (best_rank == 0) {
        return "";
    }

    std::vector<std::string> anchors;
    for (const auto& component : components) {
        const int rank = machine ? machine_anchor_rank(component.kind) : gpu_anchor_rank(component.kind);
        if (rank == best_rank) {
            anchors.push_back(component.kind + "=" + component.value);
        }
    }
    std::sort(anchors.begin(), anchors.end());
    std::ostringstream material;
    for (const auto& anchor : anchors) {
        material << anchor.size() << ':' << anchor << ';';
    }
    return material.str();
}

inline std::string select_digested_anchor_material(
    const std::vector<Component>& components,
    bool machine
) {
    int best_rank = 0;
    for (const auto& component : components) {
        best_rank = std::max(
            best_rank,
            machine
                ? machine_anchor_rank(component.kind)
                : gpu_anchor_rank(component.kind)
        );
    }
    if (best_rank == 0) {
        return "";
    }

    std::vector<std::string> anchors;
    for (const auto& component : components) {
        const int rank = machine
            ? machine_anchor_rank(component.kind)
            : gpu_anchor_rank(component.kind);
        if (rank == best_rank) {
            anchors.push_back(component.kind + "=" + component.digest);
        }
    }
    std::sort(anchors.begin(), anchors.end());
    std::ostringstream material;
    for (const auto& anchor : anchors) {
        material << anchor.size() << ':' << anchor << ';';
    }
    return material.str();
}

inline std::string bytes_to_hex(const unsigned char* value, size_t size) {
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (size_t index = 0; index < size; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(value[index]);
    }
    return output.str();
}

#pragma pack(push, 1)
struct RawSmbiosData {
    BYTE used_20_calling_method;
    BYTE major_version;
    BYTE minor_version;
    BYTE dmi_revision;
    DWORD length;
    BYTE table_data[1];
};

struct SmbiosHeader {
    BYTE type;
    BYTE length;
    WORD handle;
};
#pragma pack(pop)

inline std::string smbios_string(
    const unsigned char* structure,
    size_t structure_size,
    unsigned char string_index
) {
    if (string_index == 0 || structure_size < sizeof(SmbiosHeader)) {
        return "";
    }
    const auto* header = reinterpret_cast<const SmbiosHeader*>(structure);
    if (header->length < sizeof(SmbiosHeader) || header->length >= structure_size) {
        return "";
    }

    size_t cursor = header->length;
    unsigned char current = 1;
    while (cursor < structure_size && structure[cursor] != 0) {
        const size_t begin = cursor;
        while (cursor < structure_size && structure[cursor] != 0) {
            ++cursor;
        }
        if (current == string_index) {
            return std::string(
                reinterpret_cast<const char*>(structure + begin),
                cursor - begin
            );
        }
        if (cursor < structure_size) {
            ++cursor;
        }
        ++current;
    }
    return "";
}

inline void add_component(
    std::vector<RawComponent>& output,
    std::string kind,
    std::string value,
    int stability
) {
    RawComponent component{std::move(kind), std::move(value), stability};
    if (is_usable_component(component)) {
        output.push_back(std::move(component));
    }
}

inline std::vector<RawComponent> read_smbios_components() {
    constexpr UINT maximum_table_bytes = 16 * 1024 * 1024;
    constexpr DWORD provider =
        (static_cast<DWORD>('R') << 24) |
        (static_cast<DWORD>('S') << 16) |
        (static_cast<DWORD>('M') << 8) |
        static_cast<DWORD>('B');
    const UINT required = GetSystemFirmwareTable(provider, 0, nullptr, 0);
    if (
        required < sizeof(RawSmbiosData) ||
        required > maximum_table_bytes
    ) {
        return {};
    }

    std::vector<unsigned char> buffer(required);
    if (GetSystemFirmwareTable(provider, 0, buffer.data(), required) != required) {
        return {};
    }
    const auto* raw = reinterpret_cast<const RawSmbiosData*>(buffer.data());
    const size_t header_size = offsetof(RawSmbiosData, table_data);
    if (raw->length == 0 || header_size + raw->length > buffer.size()) {
        return {};
    }

    std::vector<RawComponent> output;
    const unsigned char* table = raw->table_data;
    const size_t table_size = raw->length;
    size_t offset = 0;
    while (offset + sizeof(SmbiosHeader) <= table_size) {
        const auto* header = reinterpret_cast<const SmbiosHeader*>(table + offset);
        if (header->length < sizeof(SmbiosHeader) || offset + header->length > table_size) {
            break;
        }

        size_t end = offset + header->length;
        while (end + 1 < table_size && !(table[end] == 0 && table[end + 1] == 0)) {
            ++end;
        }
        if (end + 1 >= table_size) {
            break;
        }
        const size_t structure_size = end + 2 - offset;
        const unsigned char* structure = table + offset;

        if (header->type == 1 && header->length >= 0x19) {
            const unsigned char* uuid = structure + 8;
            const bool all_zero = std::all_of(uuid, uuid + 16, [](unsigned char value) { return value == 0; });
            const bool all_ff = std::all_of(uuid, uuid + 16, [](unsigned char value) { return value == 0xff; });
            if (!all_zero && !all_ff) {
                add_component(output, "smbios_system_uuid", bytes_to_hex(uuid, 16), 100);
            }
            add_component(output, "system_manufacturer", smbios_string(structure, structure_size, structure[4]), 20);
            add_component(output, "system_product", smbios_string(structure, structure_size, structure[5]), 20);
            add_component(output, "system_serial", smbios_string(structure, structure_size, structure[7]), 90);
        } else if (header->type == 2 && header->length >= 0x08) {
            add_component(output, "baseboard_manufacturer", smbios_string(structure, structure_size, structure[4]), 25);
            add_component(output, "baseboard_product", smbios_string(structure, structure_size, structure[5]), 30);
            add_component(output, "baseboard_serial", smbios_string(structure, structure_size, structure[7]), 95);
        } else if (header->type == 4 && header->length >= 0x10) {
            add_component(output, "processor_id", bytes_to_hex(structure + 8, 8), 45);
        } else if (header->type == 17 && header->length > 0x1a) {
            add_component(output, "memory_serial", smbios_string(structure, structure_size, structure[0x18]), 35);
            add_component(output, "memory_part", smbios_string(structure, structure_size, structure[0x1a]), 20);
        }

        offset = end + 2;
        if (header->type == 127) {
            break;
        }
    }
    return output;
}

inline std::string read_machine_guid() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Cryptography",
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &key
        ) != ERROR_SUCCESS) {
        return "";
    }

    std::array<wchar_t, 256> buffer{};
    DWORD size = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));
    DWORD type = 0;
    const LSTATUS status = RegQueryValueExW(
        key,
        L"MachineGuid",
        nullptr,
        &type,
        reinterpret_cast<LPBYTE>(buffer.data()),
        &size
    );
    RegCloseKey(key);
    if (
        status != ERROR_SUCCESS ||
        type != REG_SZ ||
        size < sizeof(wchar_t) ||
        size > buffer.size() * sizeof(wchar_t) ||
        size % sizeof(wchar_t) != 0
    ) {
        return "";
    }
    const size_t written = size / sizeof(wchar_t);
    const auto terminator = std::find(
        buffer.begin(),
        buffer.begin() + static_cast<std::ptrdiff_t>(written),
        L'\0'
    );
    if (terminator == buffer.begin() + static_cast<std::ptrdiff_t>(written)) {
        return "";
    }
    return narrow(std::wstring(buffer.begin(), terminator));
}

inline std::wstring query_device_property(
    HDEVINFO devices,
    SP_DEVINFO_DATA& device,
    DWORD property
) {
    DWORD type = 0;
    DWORD required = 0;
    SetupDiGetDeviceRegistryPropertyW(
        devices,
        &device,
        property,
        &type,
        nullptr,
        0,
        &required
    );
    if (required == 0 || required > 64 * 1024) {
        return L"";
    }
    std::vector<unsigned char> buffer(required + sizeof(wchar_t), 0);
    if (!SetupDiGetDeviceRegistryPropertyW(
            devices,
            &device,
            property,
            &type,
            buffer.data(),
            static_cast<DWORD>(buffer.size()),
            nullptr
        )) {
        return L"";
    }
    if (
        required % sizeof(wchar_t) != 0 ||
        (
            type != REG_SZ &&
            type != REG_MULTI_SZ &&
            type != REG_EXPAND_SZ
        )
    ) {
        return L"";
    }
    const auto* value =
        reinterpret_cast<const wchar_t*>(buffer.data());
    const size_t characters = required / sizeof(wchar_t);
    const auto* terminator = std::find(
        value,
        value + characters,
        L'\0'
    );
    return terminator == value + characters
        ? L""
        : std::wstring(value, terminator);
}

inline std::wstring query_device_instance_id(HDEVINFO devices, SP_DEVINFO_DATA& device) {
    DWORD required = 0;
    SetupDiGetDeviceInstanceIdW(devices, &device, nullptr, 0, &required);
    if (required == 0 || required > 32 * 1024) {
        return L"";
    }
    std::vector<wchar_t> buffer(required + 1, L'\0');
    if (!SetupDiGetDeviceInstanceIdW(
            devices,
            &device,
            buffer.data(),
            static_cast<DWORD>(buffer.size()),
            nullptr
        )) {
        return L"";
    }
    const auto terminator = std::find(
        buffer.begin(),
        buffer.end(),
        L'\0'
    );
    return terminator == buffer.end()
        ? L""
        : std::wstring(buffer.begin(), terminator);
}

inline std::string query_device_container_id(
    HDEVINFO devices,
    SP_DEVINFO_DATA& device
) {
    GUID container{};
    DEVPROPTYPE property_type = 0;
    DWORD required = 0;
    if (!SetupDiGetDevicePropertyW(
            devices,
            &device,
            &device_container_id_property,
            &property_type,
            reinterpret_cast<PBYTE>(&container),
            sizeof(container),
            &required,
            0
        ) ||
        property_type != DEVPROP_TYPE_GUID ||
        required != sizeof(container)) {
        return "";
    }
    const auto* bytes = reinterpret_cast<const unsigned char*>(&container);
    const bool all_zero = std::all_of(
        bytes,
        bytes + sizeof(container),
        [](unsigned char value) { return value == 0; }
    );
    return all_zero ? "" : bytes_to_hex(bytes, sizeof(container));
}

inline bool is_virtual_display(const std::string& normalized) {
    static const std::array<const char*, 10> markers = {
        "ROOT-",
        "SWD-",
        "RDP",
        "REMOTE",
        "VIRTUAL",
        "BASICDISPLAY",
        "INDIRECTDISPLAY",
        "MIRROR",
        "DISPLAYLINK",
        "PARSEC"
    };
    return std::any_of(markers.begin(), markers.end(), [&](const char* marker) {
        return normalized.find(marker) != std::string::npos;
    });
}

inline std::string canonical_gpu_hardware_id(const std::string& value) {
    std::string normalized = normalize_identifier(value);
    const size_t revision = normalized.find("-REV-");
    if (revision != std::string::npos) {
        normalized.erase(revision);
    }
    return normalized;
}

struct DeviceInfoSetScope {
    HDEVINFO handle = INVALID_HANDLE_VALUE;

    DeviceInfoSetScope() = default;
    DeviceInfoSetScope(const DeviceInfoSetScope&) = delete;
    DeviceInfoSetScope& operator=(const DeviceInfoSetScope&) = delete;

    ~DeviceInfoSetScope() {
        if (handle != INVALID_HANDLE_VALUE) {
            SetupDiDestroyDeviceInfoList(handle);
        }
    }
};

inline HMODULE load_system_library(const wchar_t* file_name) {
    std::vector<wchar_t> system_directory(32 * 1024, L'\0');
    const UINT length = GetSystemDirectoryW(
        system_directory.data(),
        static_cast<UINT>(system_directory.size())
    );
    if (length == 0 || length >= system_directory.size()) {
        return nullptr;
    }
    std::wstring path(system_directory.data(), length);
    path.push_back(L'\\');
    path.append(file_name);
    return LoadLibraryW(path.c_str());
}

inline std::vector<std::string> read_nvidia_gpu_uuids() {
    using NvmlReturn = int;
    using NvmlDevice = void*;
    using NvmlInit = NvmlReturn (*)();
    using NvmlShutdown = NvmlReturn (*)();
    using NvmlDeviceGetCount = NvmlReturn (*)(unsigned int*);
    using NvmlDeviceGetHandleByIndex = NvmlReturn (*)(
        unsigned int,
        NvmlDevice*
    );
    using NvmlDeviceGetUuid = NvmlReturn (*)(
        NvmlDevice,
        char*,
        unsigned int
    );

    HMODULE module = load_system_library(L"nvml.dll");
    if (!module) {
        return {};
    }
    struct ModuleScope {
        HMODULE module = nullptr;
        ~ModuleScope() {
            if (module) {
                FreeLibrary(module);
            }
        }
    } module_scope{module};

    auto init = reinterpret_cast<NvmlInit>(
        GetProcAddress(module, "nvmlInit_v2")
    );
    if (!init) {
        init = reinterpret_cast<NvmlInit>(
            GetProcAddress(module, "nvmlInit")
        );
    }
    auto shutdown = reinterpret_cast<NvmlShutdown>(
        GetProcAddress(module, "nvmlShutdown")
    );
    auto get_count = reinterpret_cast<NvmlDeviceGetCount>(
        GetProcAddress(module, "nvmlDeviceGetCount_v2")
    );
    if (!get_count) {
        get_count = reinterpret_cast<NvmlDeviceGetCount>(
            GetProcAddress(module, "nvmlDeviceGetCount")
        );
    }
    auto get_handle = reinterpret_cast<NvmlDeviceGetHandleByIndex>(
        GetProcAddress(module, "nvmlDeviceGetHandleByIndex_v2")
    );
    if (!get_handle) {
        get_handle = reinterpret_cast<NvmlDeviceGetHandleByIndex>(
            GetProcAddress(module, "nvmlDeviceGetHandleByIndex")
        );
    }
    const auto get_uuid = reinterpret_cast<NvmlDeviceGetUuid>(
        GetProcAddress(module, "nvmlDeviceGetUUID")
    );
    if (!init || !shutdown || !get_count || !get_handle || !get_uuid) {
        return {};
    }
    if (init() != 0) {
        return {};
    }
    struct NvmlScope {
        NvmlShutdown shutdown = nullptr;
        ~NvmlScope() {
            if (shutdown) {
                (void)shutdown();
            }
        }
    } nvml_scope{shutdown};

    unsigned int count = 0;
    if (get_count(&count) != 0 || count == 0 || count > 16) {
        return {};
    }
    std::vector<std::string> uuids;
    uuids.reserve(count);
    for (unsigned int index = 0; index < count; ++index) {
        NvmlDevice device = nullptr;
        std::array<char, 96> uuid{};
        if (
            get_handle(index, &device) == 0 &&
            device != nullptr &&
            get_uuid(
                device,
                uuid.data(),
                static_cast<unsigned int>(uuid.size())
            ) == 0 &&
            uuid.back() == '\0'
        ) {
            const auto terminator = std::find(
                uuid.begin(),
                uuid.end(),
                '\0'
            );
            if (terminator != uuid.begin() && terminator != uuid.end()) {
                const std::string normalized = normalize_identifier(
                    std::string(uuid.begin(), terminator)
                );
                if (!is_placeholder(normalized)) {
                    uuids.push_back(normalized);
                }
            }
        }
        SecureZeroMemory(uuid.data(), uuid.size());
    }
    std::sort(uuids.begin(), uuids.end());
    uuids.erase(std::unique(uuids.begin(), uuids.end()), uuids.end());
    return uuids;
}

inline std::vector<RawComponent> read_gpu_components() {
    std::vector<RawComponent> output;
    for (const auto& uuid : read_nvidia_gpu_uuids()) {
        add_component(output, "gpu_vendor_uuid", uuid, 100);
    }
    DeviceInfoSetScope device_scope;
    device_scope.handle = SetupDiGetClassDevsW(
        &GUID_DEVCLASS_DISPLAY,
        nullptr,
        nullptr,
        DIGCF_PRESENT
    );
    if (device_scope.handle == INVALID_HANDLE_VALUE) {
        return output;
    }
    const HDEVINFO devices = device_scope.handle;
    for (DWORD index = 0;; ++index) {
        SP_DEVINFO_DATA device{};
        device.cbSize = sizeof(device);
        if (!SetupDiEnumDeviceInfo(devices, index, &device)) {
            if (GetLastError() == ERROR_NO_MORE_ITEMS) {
                break;
            }
            continue;
        }

        const std::string instance = normalize_identifier(narrow(query_device_instance_id(devices, device)));
        const std::string container = normalize_identifier(
            query_device_container_id(devices, device)
        );
        const std::string hardware = canonical_gpu_hardware_id(
            narrow(query_device_property(devices, device, SPDRP_HARDWAREID))
        );
        const std::string description = normalize_identifier(
            narrow(query_device_property(devices, device, SPDRP_DEVICEDESC))
        );
        const std::string combined = instance + "|" + hardware + "|" + description;
        if (is_virtual_display(combined)) {
            continue;
        }
        if (!container.empty()) {
            add_component(output, "gpu_container_id", container, 95);
        }
        if (!instance.empty()) {
            add_component(output, "gpu_instance", instance, 90);
        }
        if (!hardware.empty()) {
            add_component(output, "gpu_hardware", hardware, 80);
        }
        if (!description.empty()) {
            add_component(output, "gpu_description", description, 15);
        }
    }
    if (!output.empty()) {
        return output;
    }

    for (DWORD index = 0;; ++index) {
        DISPLAY_DEVICEW device{};
        device.cb = sizeof(device);
        if (!EnumDisplayDevicesW(nullptr, index, &device, 0)) {
            break;
        }
        const std::string value = normalize_identifier(
            narrow(device.DeviceID) + "|" + narrow(device.DeviceString)
        );
        if (!value.empty() && !is_virtual_display(value)) {
            add_component(output, "gpu_fallback", value, 30);
        }
    }
    return output;
}

}  // namespace detail

inline Fingerprint derive_from_components(
    const std::vector<Component>& component_input
) {
    Fingerprint result;
    result.components = component_input;
    if (result.components.size() < 2 || result.components.size() > 32) {
        throw std::runtime_error(
            "A device fingerprint must contain between 2 and 32 components"
        );
    }
    for (const auto& component : result.components) {
        if (!detail::is_known_component_kind(component.kind) ||
            !detail::is_lower_hex_digest(component.digest) ||
            component.stability < 0 ||
            component.stability > 100) {
            throw std::runtime_error("The device fingerprint contains an invalid component");
        }
        result.has_firmware_anchor =
            result.has_firmware_anchor ||
            detail::machine_anchor_rank(component.kind) >= 90;
        result.has_physical_gpu_anchor =
            result.has_physical_gpu_anchor ||
            detail::gpu_anchor_rank(component.kind) >= 90;
    }
    std::sort(result.components.begin(), result.components.end(), [](const Component& left, const Component& right) {
        return std::tie(left.kind, left.digest) < std::tie(right.kind, right.digest);
    });
    if (std::adjacent_find(
            result.components.begin(),
            result.components.end(),
            [](const Component& left, const Component& right) {
                return left.kind == right.kind && left.digest == right.digest;
            }
        ) != result.components.end()) {
        throw std::runtime_error("The device fingerprint contains duplicate components");
    }

    const std::string machine_anchor = detail::select_digested_anchor_material(
        result.components,
        true
    );
    const std::string gpu_anchor = detail::select_digested_anchor_material(
        result.components,
        false
    );
    if (machine_anchor.empty()) {
        throw std::runtime_error("No stable machine fingerprint anchor is available");
    }
    if (gpu_anchor.empty()) {
        throw std::runtime_error("No physical GPU fingerprint anchor is available");
    }
    result.machine_id = "hw2_" + detail::sha256_hex(
        "rageauth-device-v2|machine-components|" + machine_anchor
    );
    result.gpu_id = "gpu2_" + detail::sha256_hex(
        "rageauth-device-v2|gpu-components|" + gpu_anchor
    );

    std::vector<std::string> snapshot;
    snapshot.reserve(result.components.size());
    for (const auto& component : result.components) {
        snapshot.push_back(component.kind + "=" + component.digest);
    }
    std::sort(snapshot.begin(), snapshot.end());
    std::ostringstream snapshot_material;
    for (const auto& value : snapshot) {
        snapshot_material << value.size() << ':' << value << ';';
    }
    result.snapshot_digest = "dev2_" + detail::sha256_hex(
        "rageauth-device-v2|snapshot|" + snapshot_material.str()
    );
    return result;
}

inline Fingerprint build(
    const std::vector<RawComponent>& machine_input,
    const std::vector<RawComponent>& gpu_input
) {
    const auto machine = detail::normalize_components(machine_input);
    const auto gpu = detail::normalize_components(gpu_input);
    std::vector<Component> components;
    components.reserve(machine.size() + gpu.size());
    for (const auto& component : machine) {
        components.push_back({
            component.kind,
            detail::component_digest(component.kind, component.value),
            component.stability
        });
    }
    for (const auto& component : gpu) {
        components.push_back({
            component.kind,
            detail::component_digest(component.kind, component.value),
            component.stability
        });
    }
    if (components.size() > 32) {
        std::sort(
            components.begin(),
            components.end(),
            [](const Component& left, const Component& right) {
                const int left_rank = std::max(
                    detail::machine_anchor_rank(left.kind),
                    detail::gpu_anchor_rank(left.kind)
                );
                const int right_rank = std::max(
                    detail::machine_anchor_rank(right.kind),
                    detail::gpu_anchor_rank(right.kind)
                );
                if (left_rank != right_rank) {
                    return left_rank > right_rank;
                }
                if (left.stability != right.stability) {
                    return left.stability > right.stability;
                }
                return std::tie(left.kind, left.digest) <
                    std::tie(right.kind, right.digest);
            }
        );
        const auto best_machine = std::max_element(
            components.begin(),
            components.end(),
            [](const Component& left, const Component& right) {
                return detail::machine_anchor_rank(left.kind) <
                    detail::machine_anchor_rank(right.kind);
            }
        );
        const auto best_gpu = std::max_element(
            components.begin(),
            components.end(),
            [](const Component& left, const Component& right) {
                return detail::gpu_anchor_rank(left.kind) <
                    detail::gpu_anchor_rank(right.kind);
            }
        );
        std::vector<Component> selected;
        selected.reserve(32);
        const auto append_unique = [&selected](const Component& component) {
            if (std::none_of(
                    selected.begin(),
                    selected.end(),
                    [&](const Component& existing) {
                        return existing.kind == component.kind &&
                            existing.digest == component.digest;
                    }
                )) {
                selected.push_back(component);
            }
        };
        if (
            best_machine != components.end() &&
            detail::machine_anchor_rank(best_machine->kind) > 0
        ) {
            append_unique(*best_machine);
        }
        if (
            best_gpu != components.end() &&
            detail::gpu_anchor_rank(best_gpu->kind) > 0
        ) {
            append_unique(*best_gpu);
        }
        for (const auto& component : components) {
            if (selected.size() == 32) {
                break;
            }
            append_unique(component);
        }
        components = std::move(selected);
    }
    return derive_from_components(components);
}

inline Fingerprint collect(const std::string& device_key_id = "") {
    std::vector<RawComponent> machine = detail::read_smbios_components();
    detail::add_component(machine, "machine_guid", detail::read_machine_guid(), 60);
    if (!device_key_id.empty()) {
        detail::add_component(machine, "device_key_anchor", device_key_id, 100);
    }
    const std::vector<RawComponent> gpu = detail::read_gpu_components();
    return build(machine, gpu);
}

inline LegacyV1Fingerprint derive_legacy_v1(
    const std::string& machine_guid,
    const std::string& user_name,
    const std::string& computer_name,
    const std::vector<std::pair<std::string, std::string>>& gpu_devices
) {
    if (machine_guid.empty() || user_name.empty() || computer_name.empty()) {
        throw std::invalid_argument(
            "Legacy V1 machine identity inputs must not be empty"
        );
    }
    std::vector<std::string> devices;
    devices.reserve(gpu_devices.size());
    for (const auto& device : gpu_devices) {
        if (!device.first.empty() || !device.second.empty()) {
            devices.push_back(device.first + "|" + device.second);
        }
    }
    std::sort(devices.begin(), devices.end());
    if (devices.empty()) {
        throw std::invalid_argument(
            "Legacy V1 GPU identity requires at least one display device"
        );
    }
    std::ostringstream joined;
    for (const auto& device : devices) {
        joined << device << ';';
    }
    return {
        "hw_" + detail::sha256_hex(
            "rageauth-loader-v1|machine|" + machine_guid + "|" +
            user_name + "|" + computer_name
        ),
        "gpu_" + detail::sha256_hex(
            "rageauth-loader-v1|gpu|" + joined.str()
        ),
    };
}

inline LegacyV1Fingerprint collect_legacy_v1() {
    const std::string machine_guid = detail::read_machine_guid();
    std::array<wchar_t, 256> user_buffer{};
    DWORD user_size = static_cast<DWORD>(user_buffer.size());
    if (
        machine_guid.empty() ||
        !GetUserNameW(user_buffer.data(), &user_size) ||
        user_buffer.front() == L'\0'
    ) {
        throw std::runtime_error("Unable to collect the legacy V1 machine identity");
    }
    std::array<wchar_t, 256> computer_buffer{};
    DWORD computer_size = static_cast<DWORD>(computer_buffer.size());
    if (
        !GetComputerNameW(computer_buffer.data(), &computer_size) ||
        computer_buffer.front() == L'\0'
    ) {
        throw std::runtime_error("Unable to collect the legacy V1 computer identity");
    }

    std::vector<std::pair<std::string, std::string>> gpu_devices;
    for (DWORD index = 0;; ++index) {
        DISPLAY_DEVICEW device{};
        device.cb = sizeof(device);
        if (!EnumDisplayDevicesW(nullptr, index, &device, 0)) {
            break;
        }
        const std::string name = detail::narrow(device.DeviceString);
        const std::string id = detail::narrow(device.DeviceID);
        if (!name.empty() || !id.empty()) {
            gpu_devices.emplace_back(name, id);
        }
    }
    return derive_legacy_v1(
        machine_guid,
        detail::narrow(std::wstring(user_buffer.data())),
        detail::narrow(std::wstring(computer_buffer.data())),
        gpu_devices
    );
}

inline std::string device_key_anchor_digest(const std::string& device_key_id) {
    return detail::component_digest("device_key_anchor", device_key_id);
}

namespace testing {

inline std::string normalize_identifier(const std::string& value) {
    return detail::normalize_identifier(value);
}

inline bool is_placeholder(const std::string& value) {
    return detail::is_placeholder(detail::normalize_identifier(value));
}

}  // namespace testing

}  // namespace rageauth_device_fingerprint
