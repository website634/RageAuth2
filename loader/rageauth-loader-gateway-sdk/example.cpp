#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "rageauth_loader_gateway.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <curl/curl.h>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "user32.lib")

#ifndef RAGEAUTH_GATEWAY_URL
#define RAGEAUTH_GATEWAY_URL "https://api.ragebyte.xyz/loader-gateway"
#endif

#ifndef RAGEAUTH_LOADER_VERSION
#define RAGEAUTH_LOADER_VERSION "1.0.0"
#endif

// Set this at build time only when the certificate key-rotation process is ready.
#ifndef RAGEAUTH_TLS_SPKI_PIN
#define RAGEAUTH_TLS_SPKI_PIN ""
#endif

namespace {

class CurlRuntime {
public:
    CurlRuntime() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw std::runtime_error("Failed to initialize libcurl");
        }
    }

    ~CurlRuntime() {
        curl_global_cleanup();
    }

    CurlRuntime(const CurlRuntime&) = delete;
    CurlRuntime& operator=(const CurlRuntime&) = delete;
};

std::string narrow(const std::wstring& value) {
    if (value.empty()) {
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
        throw std::runtime_error("Failed to convert a Windows identifier to UTF-8");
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
        throw std::runtime_error("Failed to convert a Windows identifier to UTF-8");
    }
    return output;
}

std::string sha256_hex(const std::string& value) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_length = 0;
    DWORD hash_length = 0;
    DWORD result_size = 0;
    std::vector<unsigned char> object;
    std::vector<unsigned char> digest;

    auto cleanup = [&]() noexcept {
        if (hash) {
            BCryptDestroyHash(hash);
        }
        if (algorithm) {
            BCryptCloseAlgorithmProvider(algorithm, 0);
        }
    };

    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0 ||
        BCryptGetProperty(
            algorithm,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_length),
            sizeof(object_length),
            &result_size,
            0
        ) != 0 ||
        BCryptGetProperty(
            algorithm,
            BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&hash_length),
            sizeof(hash_length),
            &result_size,
            0
        ) != 0) {
        cleanup();
        throw std::runtime_error("Failed to initialize SHA-256");
    }

    object.resize(object_length);
    digest.resize(hash_length);
    if (BCryptCreateHash(algorithm, &hash, object.data(), object_length, nullptr, 0, 0) != 0 ||
        BCryptHashData(
            hash,
            reinterpret_cast<PUCHAR>(const_cast<char*>(value.data())),
            static_cast<ULONG>(value.size()),
            0
        ) != 0 ||
        BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
        cleanup();
        throw std::runtime_error("Failed to calculate SHA-256");
    }
    cleanup();

    std::ostringstream output;
    output << std::hex;
    for (unsigned char byte : digest) {
        output.width(2);
        output.fill('0');
        output << static_cast<int>(byte);
    }
    return output.str();
}

std::string read_machine_guid() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Cryptography",
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &key
        ) != ERROR_SUCCESS) {
        throw std::runtime_error("Unable to read the Windows machine identifier");
    }

    wchar_t buffer[256] = {};
    DWORD bytes = sizeof(buffer);
    DWORD type = 0;
    const LSTATUS status = RegQueryValueExW(
        key,
        L"MachineGuid",
        nullptr,
        &type,
        reinterpret_cast<LPBYTE>(buffer),
        &bytes
    );
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || type != REG_SZ || buffer[0] == L'\0') {
        throw std::runtime_error("Windows returned an invalid machine identifier");
    }
    return narrow(buffer);
}

std::string read_user_name() {
    wchar_t buffer[256] = {};
    DWORD size = static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0]));
    if (!GetUserNameW(buffer, &size) || buffer[0] == L'\0') {
        throw std::runtime_error("Unable to read the Windows user identifier");
    }
    return narrow(buffer);
}

std::string read_computer_name() {
    wchar_t buffer[256] = {};
    DWORD size = static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0]));
    if (!GetComputerNameW(buffer, &size) || buffer[0] == L'\0') {
        throw std::runtime_error("Unable to read the Windows computer identifier");
    }
    return narrow(buffer);
}

std::string read_gpu_identity() {
    std::vector<std::string> devices;
    for (DWORD index = 0;; ++index) {
        DISPLAY_DEVICEW device = {};
        device.cb = sizeof(device);
        if (!EnumDisplayDevicesW(nullptr, index, &device, 0)) {
            break;
        }
        const std::string name = narrow(device.DeviceString);
        const std::string id = narrow(device.DeviceID);
        if (!name.empty() || !id.empty()) {
            devices.push_back(name + "|" + id);
        }
    }
    std::sort(devices.begin(), devices.end());
    if (devices.empty()) {
        throw std::runtime_error("Unable to determine a stable GPU identifier");
    }

    std::ostringstream joined;
    for (const auto& device : devices) {
        joined << device << ';';
    }
    return joined.str();
}

rageauth_loader_gateway::HardwareIds create_hardware_ids() {
    const std::string machine_material =
        "rageauth-loader-v1|machine|" + read_machine_guid() + "|" +
        read_user_name() + "|" + read_computer_name();
    const std::string gpu_material = "rageauth-loader-v1|gpu|" + read_gpu_identity();
    return {
        "hw_" + sha256_hex(machine_material),
        "gpu_" + sha256_hex(gpu_material),
    };
}

std::string read_license() {
    std::cout << "Enter license key: ";
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD original_mode = 0;
    const bool hide_input = input != INVALID_HANDLE_VALUE &&
        GetConsoleMode(input, &original_mode) &&
        SetConsoleMode(input, original_mode & ~ENABLE_ECHO_INPUT);

    std::string license;
    std::getline(std::cin, license);
    if (hide_input) {
        SetConsoleMode(input, original_mode);
        std::cout << '\n';
    }
    if (!std::cin || license.empty()) {
        throw std::runtime_error("A license key is required");
    }
    return license;
}

void secure_clear(std::string& value) noexcept {
    if (!value.empty()) {
        SecureZeroMemory(value.data(), value.size());
        value.clear();
    }
}

void show_gateway_error(const rageauth_loader_gateway::GatewayError& error) {
    if (error.code() == "loader_update_required") {
        const std::string title = error.title().empty() ? "Loader unavailable" : error.title();
        const std::string message = error.server_message().empty() ? error.what() : error.server_message();
        MessageBoxA(nullptr, message.c_str(), title.c_str(), MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
        return;
    }

    if (error.code() == "license_not_found") {
        std::cerr << "License not found.\n";
    } else if (error.code() == "license_inactive_or_banned") {
        std::cerr << "License is expired, inactive, or banned.\n";
    } else if (error.code() == "hwid_mismatch") {
        std::cerr << "License is bound to a different machine.\n";
    } else if (error.code() == "gpu_hwid_mismatch") {
        std::cerr << "License is bound to a different GPU.\n";
    } else if (error.code() == "session_expired" || error.code() == "session_revoked") {
        std::cerr << "The authenticated session ended. Enter the license again.\n";
    } else {
        std::cerr << "RageAuth rejected the request (" << error.code() << ").\n";
    }
}

}  // namespace

int main() {
    try {
        CurlRuntime curl;
        const auto hardware = create_hardware_ids();

        rageauth_loader_gateway::Config config{};
        config.gateway_url = RAGEAUTH_GATEWAY_URL;
        config.loader_version = RAGEAUTH_LOADER_VERSION;
        config.pinned_public_key_sha256 = RAGEAUTH_TLS_SPKI_PIN;
        config.timeout_seconds = 15;
        config.session_rotation_window_seconds = 60;
        config.require_tls_public_key_pin = !config.pinned_public_key_sha256.empty();
        config.allow_insecure_http = false;
        config.auto_rotate_session = true;
        config.max_response_bytes = 256 * 1024;
        config.auto_presence_heartbeat = true;
        config.presence_heartbeat_seconds = 20;
        config.require_encrypted_responses = true;

        rageauth_loader_gateway::Client client(std::move(config));
        try {
            std::string license = read_license();
            rageauth_loader_gateway::LoginResult login;
            try {
                login = client.login(license, hardware);
            } catch (...) {
                secure_clear(license);
                throw;
            }
            secure_clear(license);
            if (!login.success) {
                throw std::runtime_error("RageAuth returned an unsuccessful login");
            }

            const auto session = client.check_session(hardware);
            if (!session.success || !session.membership.is_active) {
                throw std::runtime_error("The license membership is not active");
            }

            // Keep protected features behind a fresh server-authorized action.
            client.protected_action(hardware);

            std::cout << "License accepted.\n";
            if (session.membership.is_lifetime) {
                std::cout << "Duration: lifetime\n";
            } else {
                std::cout << "Expires at: " << session.membership.active_until << '\n';
                std::cout << "Remaining seconds: " << session.membership.remaining_seconds << '\n';
            }

            // Start the protected application only after all checks above pass.
            // launch_protected_application();

            client.logout(hardware);
        } catch (...) {
            if (client.has_session()) {
                try {
                    client.logout(hardware);
                } catch (...) {
                    // The server presence timeout will mark an unreachable session offline.
                }
            }
            throw;
        }
    } catch (const rageauth_loader_gateway::GatewayError& error) {
        show_gateway_error(error);
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Loader error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
