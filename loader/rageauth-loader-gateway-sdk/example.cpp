#include "rageauth_loader_gateway.hpp"

#include <curl/curl.h>

#include <cstdlib>
#include <iostream>
#include <string>

static std::string get_hardware_id() {
    const char* computer_name = std::getenv("COMPUTERNAME");
    if (computer_name && *computer_name) {
        return std::string("win-") + computer_name;
    }
    return "replace-with-stable-hwid";
}

static std::string get_gpu_hardware_id() {
    return "replace-with-stable-gpu-hwid";
}

int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);

    try {
        rageauth_loader_gateway::Client client({
            "https://api.ragebyte.xyz/loader-gateway",
            "1.0.0",
            "",
            15,
        });

        std::cout << "Enter license key: ";
        std::string license;
        std::getline(std::cin, license);

        rageauth_loader_gateway::HardwareIds hardware{
            get_hardware_id(),
            get_gpu_hardware_id(),
        };

        const auto login = client.login(license, hardware);
        if (!login.success) {
            throw std::runtime_error("license login failed");
        }

        const auto session = client.check_session(hardware);
        const auto presence = client.heartbeat(hardware);
        std::cout << "Authenticated user: " << session.user_id << "\n";
        std::cout << "Presence: " << presence.presence_status << "\n";
        std::cout << "Gateway session expires at: " << session.expires_at << "\n";
        if (session.membership.is_lifetime) {
            std::cout << "License duration: lifetime\n";
        } else {
            std::cout << "License expires at: " << session.membership.active_until << "\n";
            std::cout << "License remaining seconds: " << session.membership.remaining_seconds << "\n";
        }

        const auto protected_response = client.protected_action(hardware);
        std::cout << protected_response.value("message", "OK") << "\n";

        client.logout(hardware);
    } catch (const rageauth_loader_gateway::GatewayError& error) {
        std::cerr << "RageAuth gateway error (" << error.status_code() << "): "
                  << error.what() << "\n";
        std::cerr << "Code: " << error.code() << "\n";
        if (error.code() == "license_not_found") {
            std::cerr << "The license key does not exist or cannot be used for this app.\n";
        } else if (error.code() == "hwid_mismatch") {
            std::cerr << "This license/session is bound to a different machine HWID.\n";
        } else if (error.code() == "gpu_hwid_mismatch") {
            std::cerr << "This session is bound to a different GPU HWID.\n";
        }
        curl_global_cleanup();
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << "\n";
        curl_global_cleanup();
        return 1;
    }

    curl_global_cleanup();
    return 0;
}
