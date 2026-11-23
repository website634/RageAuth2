#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#if defined(__has_include)
#if __has_include("rageauth_build_config.hpp")
#include "rageauth_build_config.hpp"
#endif
#endif

#include "rageauth_loader_gateway_v2.hpp"

#include <windows.h>
#include <curl/curl.h>
#include <conio.h>

#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>

#ifndef RAGEAUTH_V2_GATEWAY_URL
#define RAGEAUTH_V2_GATEWAY_URL "https://gateway.example.invalid/loader-gateway"
#endif

#ifndef RAGEAUTH_V2_APPLICATION_ID
#define RAGEAUTH_V2_APPLICATION_ID "00000000-0000-4000-8000-000000000000"
#endif

#ifndef RAGEAUTH_V2_LOADER_VERSION
#define RAGEAUTH_V2_LOADER_VERSION "2.0.0"
#endif

#ifndef RAGEAUTH_V2_ARTIFACT_ID
#define RAGEAUTH_V2_ARTIFACT_ID "loader-win64"
#endif

#ifndef RAGEAUTH_V2_FILE_ID
#define RAGEAUTH_V2_FILE_ID ""
#endif

#ifndef RAGEAUTH_V2_SIGNING_KEY_ID
#define RAGEAUTH_V2_SIGNING_KEY_ID "deployment-key-id"
#endif

#ifndef RAGEAUTH_V2_SERVER_PUBLIC_KEY
#define RAGEAUTH_V2_SERVER_PUBLIC_KEY "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
#endif

#ifndef RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID
#define RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID "next-deployment-key-id"
#endif

#ifndef RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY
#define RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
#endif

#ifndef RAGEAUTH_V2_TLS_SPKI_PIN
#define RAGEAUTH_V2_TLS_SPKI_PIN \
    "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=;" \
    "sha256//BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
#endif

#ifndef RAGEAUTH_ENABLE_HARDWARE_INVENTORY
#define RAGEAUTH_ENABLE_HARDWARE_INVENTORY 0
#endif

#ifndef RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION
#define RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION "privacy-notice-v1"
#endif

#ifndef RAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART
#define RAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART 0
#endif

namespace {

class CurlRuntime {
public:
    CurlRuntime() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw std::runtime_error("Unable to initialize libcurl");
        }
    }

    ~CurlRuntime() {
        curl_global_cleanup();
    }

    CurlRuntime(const CurlRuntime&) = delete;
    CurlRuntime& operator=(const CurlRuntime&) = delete;
};

std::string read_license() {
    std::cout << "Enter license key: ";
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD original_mode = 0;
    const bool hidden =
        input != INVALID_HANDLE_VALUE &&
        GetConsoleMode(input, &original_mode) &&
        SetConsoleMode(input, original_mode & ~ENABLE_ECHO_INPUT);

    std::string license;
    std::getline(std::cin, license);
    if (hidden) {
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

bool has_interactive_console() noexcept {
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    return input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode) != 0;
}

void wait_for_console_acknowledgement() noexcept {
    if (!has_interactive_console()) {
        return;
    }
    std::cout << "\nPress Enter to close..." << std::flush;
    std::cin.clear();
    std::string ignored;
    std::getline(std::cin, ignored);
}

void monitor_authenticated_session(
    rageauth_loader_gateway_v2::Client& client,
    const rageauth_loader_gateway_v2::HardwareIds& hardware
) {
    using Clock = std::chrono::steady_clock;

    if (!has_interactive_console()) {
        const auto presence = client.heartbeat(hardware);
        if (!presence.success) {
            throw std::runtime_error("The presence heartbeat was rejected");
        }
        return;
    }

    std::cout << "\nSession active. Press Enter to close..." << std::flush;
    auto next_heartbeat = Clock::now();
    while (true) {
        if (_kbhit() != 0) {
            const int character = _getch();
            if (character == '\r' || character == '\n') {
                std::cout << '\n';
                return;
            }
            if (character == 0 || character == 0xe0) {
                (void)_getch();
            }
        }

        const auto now = Clock::now();
        if (now >= next_heartbeat) {
            const auto presence = client.heartbeat(hardware);
            if (!presence.success) {
                throw std::runtime_error("The presence heartbeat was rejected");
            }
#if RAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART
            if (presence.maintenance_restart.available) {
                const auto restart =
                    client.prompt_and_resolve_maintenance_restart(
                        presence.maintenance_restart,
                        hardware
                    );
                if (restart.user_approved && !restart.restart_scheduled) {
                    throw std::runtime_error(
                        "Windows could not schedule the approved restart"
                    );
                }
            }
#endif
            const long interval_seconds = std::clamp(
                presence.next_heartbeat_seconds,
                10L,
                60L
            );
            next_heartbeat = now + std::chrono::seconds(interval_seconds);
        }
        Sleep(100);
    }
}

void display_gateway_error(
    const rageauth_loader_gateway_v2::GatewayError& error
) noexcept {
    std::cerr << error.display_message() << '\n';
    std::cerr << "Diagnostic: internal=" << error.code()
              << ", HTTP=" << error.status_code() << '\n';
    if (error.code() == "loader_update_required") {
        MessageBoxA(
            nullptr,
            error.user_explanation().c_str(),
            error.user_title().c_str(),
            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND
        );
        return;
    }
    wait_for_console_acknowledgement();
}

}  // namespace

int main() {
    try {
        if (std::string(RAGEAUTH_V2_GATEWAY_URL).find(".invalid") != std::string::npos) {
            throw std::runtime_error(
                "Review build is intentionally disconnected. Supply deployment trust values at build time."
            );
        }

        CurlRuntime curl;
        const auto hardware = rageauth_loader_gateway_v2::HardwareIds::collect(
            RAGEAUTH_V2_APPLICATION_ID
        );
        rageauth_loader_gateway_v2::Config config{};
        config.gateway_url = RAGEAUTH_V2_GATEWAY_URL;
        config.application_id = RAGEAUTH_V2_APPLICATION_ID;
        config.loader_version = RAGEAUTH_V2_LOADER_VERSION;
        config.server_signing_key_id = RAGEAUTH_V2_SIGNING_KEY_ID;
        config.server_signing_public_key = RAGEAUTH_V2_SERVER_PUBLIC_KEY;
        config.secondary_server_signing_key_id =
            RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID;
        config.secondary_server_signing_public_key =
            RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY;
        config.pinned_public_key_sha256 = RAGEAUTH_V2_TLS_SPKI_PIN;
        config.trusted_ca_pem = RAGEAUTH_V2_TLS_CA_PEM;
        config.require_tls_public_key_pin = true;
        config.allow_insecure_http = false;
        config.auto_rotate_session = true;
        // The example owns this loop so signed status changes reach its UI.
        config.auto_presence_heartbeat = false;
        config.require_encrypted_responses = true;
#if RAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART
        config.enable_user_confirmed_maintenance_restart = true;
#else
        config.enable_user_confirmed_maintenance_restart = false;
#endif
#if RAGEAUTH_ENABLE_HARDWARE_INVENTORY
        config.hardware_inventory_provider = [] {
#if RAGEAUTH_ENABLE_EXTENDED_DEVICE_TELEMETRY
            return rageauth_hardware_inventory::collect(
                RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION,
                rageauth_hardware_inventory::CollectionOptions::extended()
            );
#else
            return rageauth_hardware_inventory::collect(
                RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION
            );
#endif
        };
#endif

        rageauth_loader_gateway_v2::Client client(std::move(config));
        std::string license = read_license();
        try {
            const auto login = client.login(license, hardware);
            secure_clear(license);
            if (!login.success) {
                throw std::runtime_error("RageAuth returned an unsuccessful login");
            }

            std::cout << "License time: "
                      << rageauth_loader_gateway_v2::format_license_time(
                             login.membership
                         )
                      << '\n';

            const auto session = client.check_session(hardware);
            if (!session.success || !session.membership.is_active) {
                throw std::runtime_error("The license membership is not active");
            }

            const auto context = client.fetch_context(hardware);
            std::cout << "Application: " << context.application_name << '\n';
            std::cout << "User: " << context.username << '\n';
            std::cout << "Variables available: " << context.variables.size()
                      << '\n';
            for (const auto& file : context.files) {
                std::cout << "Context file: " << file.name
                          << " (file_id=" << file.id << ")\n";
            }

            const std::string configured_file_id = RAGEAUTH_V2_FILE_ID;
            if (!configured_file_id.empty()) {
                const auto listed = std::find_if(
                    context.files.begin(),
                    context.files.end(),
                    [&configured_file_id](const auto& file) {
                        return file.id == configured_file_id;
                    }
                );
                if (listed == context.files.end()) {
                    throw std::runtime_error(
                        "Configured File ID is not available to this application"
                    );
                }
                size_t file_bytes = 0;
                client.download_file_to(
                    configured_file_id,
                    hardware,
                    [&file_bytes](
                        const rageauth_loader_gateway_v2::DownloadedFileMetadata& metadata,
                        const unsigned char* data,
                        size_t size
                    ) {
                        if (!data || size == 0 || size != metadata.size_bytes) {
                            throw std::runtime_error(
                                "Verified File ID download was empty"
                            );
                        }
                        file_bytes = size;
                        // Consume verified bytes here. Do not write secrets to logs.
                    }
                );
                std::cout << "Verified File ID bytes: " << file_bytes << '\n';
            }

#if RAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART
            const auto presence = client.heartbeat(hardware);
            if (presence.maintenance_restart.available) {
                const auto restart =
                    client.prompt_and_resolve_maintenance_restart(
                        presence.maintenance_restart,
                        hardware
                    );
                if (
                    restart.user_approved &&
                    !restart.restart_scheduled
                ) {
                    throw std::runtime_error(
                        "Windows could not schedule the approved restart"
                    );
                }
            }
#endif

            const auto artifact = client.request_artifact(hardware);
            if (!artifact.success ||
                artifact.artifact_id != RAGEAUTH_V2_ARTIFACT_ID) {
                throw std::runtime_error(
                    "Protected artifact variant did not match this loader"
                );
            }

            size_t downloaded_bytes = 0;
            client.download_artifact_to(
                artifact,
                hardware,
                [&downloaded_bytes](
                    const unsigned char* data,
                    size_t size
                ) {
                    if (!data || size == 0) {
                        throw std::runtime_error(
                            "Verified protected artifact was empty"
                        );
                    }
                    downloaded_bytes = size;
                    // Hand verified bytes to the loader's in-memory consumer.
                }
            );

            std::cout << "License and protected download accepted.\n";
            std::cout << "Artifact variant: " << artifact.artifact_id << '\n';
            std::cout << "SHA-256: " << artifact.artifact_sha256 << '\n';
            std::cout << "Verified bytes: " << downloaded_bytes << '\n';
            monitor_authenticated_session(client, hardware);
            client.logout(hardware);
        } catch (...) {
            secure_clear(license);
            if (client.has_session()) {
                try {
                    client.logout(hardware);
                } catch (...) {
                    // The server expires unreachable sessions.
                }
            }
            throw;
        }
        return 0;
    } catch (const rageauth_loader_gateway_v2::GatewayError& error) {
        display_gateway_error(error);
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Loader error: " << error.what() << '\n';
        wait_for_console_acknowledgement();
        return 1;
    }
}
