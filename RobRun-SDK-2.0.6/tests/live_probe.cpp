#include "rageauth_rubrun_client.hpp"

#include <iostream>
#include <thread>

int main(int argc, char** argv) {
    using namespace std::chrono_literals;
    namespace rr = rageauth_rubrun;
    const bool verify_fixture = argc == 2 && std::string_view(argv[1]) == "--verify-text-fixture";
    if (argc != 1 && !verify_fixture) return 9;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
    struct Cleanup { ~Cleanup() { curl_global_cleanup(); } } cleanup;
    try {
        rr::sdk::Client client(rr::make_config());
        const auto hardware = rr::sdk::HardwareIds::collect(RAGEAUTH_V2_APPLICATION_ID);
        {
            struct License {
                std::string text;
                ~License() { if (!text.empty()) sodium_memzero(text.data(), text.size()); }
            } license;
            if (!std::getline(std::cin, license.text) || license.text.empty()) return 2;
            if (!client.check_loader_status().success || !client.login(license.text, hardware).success) return 3;
        }
        std::cout << "Signed status and test login passed\n" << std::flush;
        const auto context = client.fetch_context(hardware);
        if (!context.success || context.application_id != RAGEAUTH_V2_APPLICATION_ID ||
            !context.membership.is_active || context.membership.is_lifetime ||
            context.membership.remaining_seconds < 1 || context.membership.remaining_seconds > 62) return 4;
        if (!client.rotate_session(hardware).success || !client.check_session(hardware).membership.is_active) return 12;
        if (client.session_expiry_deadline() <= rr::ProductHeartbeat::Clock::now()) return 13;
        std::cout << "Verified session rotation and a check with the rotated session\n" << std::flush;
        rr::ProductHeartbeat lease;
        rr::poll_product(lease, client, hardware);
        if (!lease.allowed() || lease.presence() != rr::Presence::online) return 5;
        std::cout << "Verified application context and online heartbeat passed\n" << std::flush;
        if (verify_fixture) {
            constexpr std::string_view expected_hash =
                "f5cfd00b5f6461afa71da3d299ee12f916f805de41d85eff97bbfe8b2d6cc094";
            const auto ticket = client.request_artifact(hardware);
            if (!ticket.success || ticket.artifact_sha256 != expected_hash) return 10;
            unsigned verified_calls = 0;
            client.download_artifact_to(ticket, hardware, [&](const unsigned char* bytes, size_t size) {
                if (bytes == nullptr || size != 98) throw std::runtime_error("Expected plain-text fixture");
                unsigned char digest[crypto_hash_sha256_BYTES]{};
                char hex[crypto_hash_sha256_BYTES * 2 + 1]{};
                if (crypto_hash_sha256(digest, bytes, size) != 0 ||
                    sodium_bin2hex(hex, sizeof(hex), digest, sizeof(digest)) == nullptr ||
                    std::string_view(hex) != expected_hash) {
                    throw std::runtime_error("Plain-text fixture digest did not match");
                }
                ++verified_calls;
            });
            if (verified_calls != 1) return 11;
            std::cout << "Verified the inert plain-text download without writing or executing it\n" << std::flush;
        }
        const auto deadline = rr::ProductHeartbeat::Clock::now() + 75s;
        const auto consume_stop = [](rr::StopReason reason) {
            if (reason != rr::StopReason::membership_inactive) {
                throw std::runtime_error("Unexpected entitlement stop reason");
            }
        };
        for (;;) {
            if (rr::ProductHeartbeat::Clock::now() > deadline) return 6;
            if (lease.dispatch_stop_once(consume_stop)) break;
            rr::poll_product(lease, client, hardware);
            std::this_thread::sleep_for(100ms);
        }
        if (lease.allowed() || lease.dispatch_stop_once(consume_stop)) return 7;
        std::cout << "Product-only stop callback fired exactly once at expiry\n" << std::flush;
        std::this_thread::sleep_for(3s);
        try {
            if (client.check_session(hardware).membership.is_active) return 8;
        } catch (const rr::sdk::GatewayError& error) {
            if (error.code() != "inactive_membership" && error.code() != "license_expired" &&
                error.code() != "session_expired" && error.code() != "session_invalid" &&
                !(error.code() == "auth_failed" && error.status_code() == 403)) throw;
        }
        std::cout << "Backend denied the expired test session\n";
        try { client.logout(hardware); } catch (const rr::sdk::GatewayError&) {}
        return 0;
    } catch (const rr::sdk::GatewayError& error) {
        std::cerr << error.display_message() << '\n';
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
    }
    return 1;
}
