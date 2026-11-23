#include "rageauth_rubrun_client.hpp"

#include <atomic>
#include <conio.h>
#include <iostream>
#include <thread>

namespace {
namespace rr = rageauth_rubrun;

struct LicenseInput {
    std::string value;
    ~LicenseInput() {
        if (!value.empty()) sodium_memzero(value.data(), value.size());
    }
};

void read_license(LicenseInput& input) {
    const HANDLE console = GetStdHandle(STD_INPUT_HANDLE);
    DWORD original = 0;
    if (!GetConsoleMode(console, &original) || !SetConsoleMode(console, original & ~ENABLE_ECHO_INPUT)) {
        throw std::runtime_error("An interactive console is required for hidden license input.");
    }
    struct Reset {
        HANDLE handle;
        DWORD mode;
        ~Reset() { SetConsoleMode(handle, mode); }
    } reset{console, original};
    std::cout << "Rob Run license: " << std::flush;
    if (!std::getline(std::cin, input.value) || input.value.empty()) {
        throw std::runtime_error("No license was entered.");
    }
    std::cout << '\n';
}
}  // namespace

int main() {
    using namespace std::chrono_literals;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
    struct Cleanup { ~Cleanup() { curl_global_cleanup(); } } cleanup;
    try {
        rr::sdk::Client client(rr::make_config());
        const auto hardware = rr::sdk::HardwareIds::collect(RAGEAUTH_V2_APPLICATION_ID);
        {
            LicenseInput license;
            read_license(license);
            if (!client.login(license.value, hardware).success) return 1;
        }

        rr::ProductHeartbeat lease;
        std::atomic<bool> finished{false};
        std::thread worker([&] {
            while (!finished.load()) {
                rr::poll_product(lease, client, hardware);
                std::this_thread::sleep_for(200ms);
            }
        });
        struct JoinWorker {
            std::atomic<bool>& finished;
            std::thread& worker;
            ~JoinWorker() {
                finished.store(true);
                if (worker.joinable()) worker.join();
            }
        } join_worker{finished, worker};

        std::cout << "Checking product access. Press Q to exit.\n";
        bool showing_ready = false;
        while (!finished.load()) {
            if (_kbhit() && (_getch() == 'q')) finished.store(true);
            if (lease.allowed() && !showing_ready) {
                std::cout << "Verified product access.\n";
                showing_ready = true;
            }
            lease.dispatch_stop_once([&](rr::StopReason) {
                // Stop this application's own features here, on the owner thread.
                finished.store(true);
                std::cout << "Product authorization ended.\n";
            });
            std::this_thread::sleep_for(100ms);
        }
        worker.join();
        try { client.logout(hardware); } catch (const rr::sdk::GatewayError&) {}
        return 0;
    } catch (const rr::sdk::GatewayError& error) {
        std::cerr << error.display_message() << '\n';
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
    }
    return 1;
}
