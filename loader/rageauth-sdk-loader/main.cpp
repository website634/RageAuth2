#define WIN32_LEAN_AND_MEAN

#include "../rageauth-loader-gateway-sdk/rageauth_loader_gateway.hpp"

#include <windows.h>
#include <bcrypt.h>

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

static constexpr const char* kGatewayUrl = "https://api.ragebyte.xyz/loader-gateway";
static constexpr const char* kLoaderVersion = "1.0.0";

static std::string read_environment(const char* name) {
    const DWORD required = GetEnvironmentVariableA(name, nullptr, 0);
    if (required == 0) {
        return "";
    }
    std::string value(required, '\0');
    const DWORD written = GetEnvironmentVariableA(name, value.data(), required);
    if (written == 0 || written >= required) {
        return "";
    }
    value.resize(written);
    return value;
}

static std::string narrow(const std::wstring& value) {
    if (value.empty()) {
        return "";
    }
    int count = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string output(count, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), output.data(), count, nullptr, nullptr);
    return output;
}

static std::string sha256_hex(const std::string& value) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_length = 0;
    DWORD data_length = 0;
    std::vector<std::uint8_t> object;
    std::uint8_t digest[32] = {};

    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        throw std::runtime_error("BCryptOpenAlgorithmProvider failed");
    }
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_length), sizeof(object_length), &data_length, 0) != 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        throw std::runtime_error("BCryptGetProperty failed");
    }
    object.resize(object_length);
    if (BCryptCreateHash(algorithm, &hash, object.data(), object_length, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        throw std::runtime_error("BCryptCreateHash failed");
    }

    BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(value.data())), static_cast<ULONG>(value.size()), 0);
    BCryptFinishHash(hash, digest, sizeof(digest), 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);

    std::ostringstream output;
    output << std::hex;
    for (std::uint8_t byte : digest) {
        output.width(2);
        output.fill('0');
        output << static_cast<int>(byte);
    }
    return output.str();
}

static std::string read_machine_guid() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return "unknown-machine-guid";
    }

    wchar_t buffer[256] = {};
    DWORD bytes = sizeof(buffer);
    DWORD type = 0;
    auto result = RegQueryValueExW(key, L"MachineGuid", nullptr, &type, reinterpret_cast<LPBYTE>(buffer), &bytes);
    RegCloseKey(key);
    return result == ERROR_SUCCESS && type == REG_SZ ? narrow(buffer) : "unknown-machine-guid";
}

static std::string read_user_name() {
    wchar_t buffer[256] = {};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    return GetUserNameW(buffer, &size) ? narrow(buffer) : "unknown-user";
}

static std::string read_computer_name() {
    wchar_t buffer[256] = {};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    return GetComputerNameW(buffer, &size) ? narrow(buffer) : "unknown-computer";
}

static std::string read_gpu_identity() {
    std::vector<std::string> devices;
    for (DWORD index = 0;; ++index) {
        DISPLAY_DEVICEW device = {};
        device.cb = sizeof(device);
        if (!EnumDisplayDevicesW(nullptr, index, &device, 0)) {
            break;
        }
        std::string name = narrow(device.DeviceString);
        std::string id = narrow(device.DeviceID);
        if (!name.empty() || !id.empty()) {
            devices.push_back(name + "|" + id);
        }
    }
    if (devices.empty()) {
        return "unknown-gpu";
    }
    std::sort(devices.begin(), devices.end());
    std::ostringstream joined;
    for (const auto& device : devices) {
        joined << device << ";";
    }
    return joined.str();
}

static rageauth_loader_gateway::HardwareIds create_hardware_ids() {
    std::string machine_material = "rageauth-loader-v1|machine|" + read_machine_guid() + "|" + read_user_name() + "|" + read_computer_name();
    std::string gpu_material = "rageauth-loader-v1|gpu|" + read_gpu_identity();
    return {
        "hw_" + sha256_hex(machine_material),
        "gpu_" + sha256_hex(gpu_material)
    };
}

static void print_gateway_error(const rageauth_loader_gateway::GatewayError& error) {
    std::cout << "[!] authentication failed\n";
    std::cout << "    HTTP: " << error.status_code() << "\n";
    std::cout << "    code: " << error.code() << "\n";
    std::cout << "    message: " << error.what() << "\n";

    if (error.code() == "loader_update_required") {
        const std::string title = error.title().empty() ? "Loader update required" : error.title();
        const std::string message = error.server_message().empty() ? error.what() : error.server_message();
        std::cout << "    title: " << title << "\n";
        std::cout << "    action: closing loader until the service is back online\n";
        MessageBoxA(nullptr, message.c_str(), title.c_str(), MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    } else if (error.code() == "license_not_found") {
        std::cout << "    reason: license does not exist or cannot be used for this app\n";
    } else if (error.code() == "hwid_mismatch") {
        std::cout << "    reason: this license/session is bound to a different machine HWID\n";
    } else if (error.code() == "gpu_hwid_mismatch") {
        std::cout << "    reason: this session is bound to a different GPU HWID\n";
    } else if (error.code() == "license_inactive_or_banned") {
        std::cout << "    reason: license is inactive, expired, or banned\n";
    }
}

int main(int argc, char** argv) {
    curl_global_init(CURL_GLOBAL_DEFAULT);

    try {
        std::string license;
        bool no_wait = false;
        bool test_rotation = false;
        int hold_seconds = 0;
        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--license" && i + 1 < argc) {
                license = argv[++i];
            } else if (arg == "--no-wait") {
                no_wait = true;
            } else if (arg == "--test-rotation") {
                test_rotation = true;
            } else if (arg == "--hold-seconds" && i + 1 < argc) {
                hold_seconds = std::clamp(std::stoi(argv[++i]), 0, 600);
            }
        }

        auto hardware = create_hardware_ids();
        const std::string tls_pin = read_environment("RAGEAUTH_TLS_PIN");
        std::cout << "RageAuth C++ SDK loader\n";
        std::cout << "Gateway: " << kGatewayUrl << "\n";
        std::cout << "Loader version: " << kLoaderVersion << "\n";
        std::cout << "HWID: " << hardware.hardware_id << "\n";
        std::cout << "GPU HWID: " << hardware.gpu_hardware_id << "\n\n";
        std::cout << "TLS public-key pinning: " << (tls_pin.empty() ? "disabled" : "enabled") << "\n\n";

        rageauth_loader_gateway::Config config{};
        config.gateway_url = kGatewayUrl;
        config.loader_version = kLoaderVersion;
        config.pinned_public_key_sha256 = tls_pin;
        config.timeout_seconds = 15;
        config.session_rotation_window_seconds = 60;
        config.require_tls_public_key_pin = !tls_pin.empty();
        config.auto_rotate_session = true;
        config.max_response_bytes = 256 * 1024;
        config.auto_presence_heartbeat = true;
        config.presence_heartbeat_seconds = 20;
        config.require_encrypted_responses = true;
        rageauth_loader_gateway::Client client(std::move(config));

        const auto loader_status = client.check_loader_status();
        std::cout << ">> loader status\n";
        std::cout << "[+] " << loader_status.status << "\n";
        std::cout << "    revision: " << loader_status.revision << "\n";

        if (license.empty()) {
            std::cout << "Enter license key: ";
            std::getline(std::cin, license);
        }

        std::cout << "\n>> login\n";
        auto login = client.login(license, hardware);
        if (!license.empty()) {
            SecureZeroMemory(license.data(), license.size());
            license.clear();
        }
        std::cout << "[+] sign-in successful\n";
        std::cout << "    gateway session ttl: " << login.expires_in << " seconds\n";
        std::cout << "    gateway session expires at: " << login.expires_at << "\n";

        const auto presence = client.heartbeat(hardware);
        std::cout << "\n>> presence\n";
        std::cout << "[+] " << presence.presence_status << "\n";
        std::cout << "    next heartbeat: " << presence.next_heartbeat_seconds << " seconds\n";

        if (test_rotation) {
            std::cout << "\n>> forced session rotation\n";
            const auto rotated = client.rotate_session(hardware);
            std::cout << "[+] session rotated\n";
            std::cout << "    replacement session ttl: " << rotated.expires_in << " seconds\n";
            std::cout << "    replacement session expires at: " << rotated.expires_at << "\n";
        }

        std::cout << "\n>> session\n";
        auto session = client.check_session(hardware);
        std::cout << "[+] session valid\n";
        std::cout << "    user id: " << session.user_id << "\n";
        std::cout << "    gateway session expires at: " << session.expires_at << "\n";
        if (session.membership.is_lifetime) {
            std::cout << "    license: lifetime\n";
        } else {
            std::cout << "    license expires at: " << session.membership.active_until << "\n";
            std::cout << "    license remaining seconds: " << session.membership.remaining_seconds << "\n";
        }

        std::cout << "\n>> protected gateway check\n";
        auto protected_response = client.protected_action(hardware);
        std::cout << "[+] " << protected_response.value("message", std::string("OK")) << "\n";

        if (hold_seconds > 0) {
            std::cout << "\n>> presence hold\n";
            std::cout << "[+] keeping the authenticated session online for "
                      << hold_seconds << " seconds\n";
            Sleep(static_cast<DWORD>(hold_seconds) * 1000);
        }

        client.logout(hardware);
        std::cout << "\n[+] logout complete\n";

        if (!no_wait) {
            std::cout << "\nPress Enter to close...";
            std::cin.get();
        }
    } catch (const rageauth_loader_gateway::GatewayError& error) {
        print_gateway_error(error);
        curl_global_cleanup();
        return 1;
    } catch (const std::exception& error) {
        std::cout << "[!] loader failed\n";
        std::cout << "    " << error.what() << "\n";
        curl_global_cleanup();
        return 1;
    }

    curl_global_cleanup();
    return 0;
}
