#include "rageauth_device_fingerprint.hpp"

#include <iostream>

int main() {
    try {
        const auto fingerprint = rageauth_device_fingerprint::collect();
        std::cout << "version=" << fingerprint.version << '\n';
        std::cout << "machine_id=" << fingerprint.machine_id << '\n';
        std::cout << "gpu_id=" << fingerprint.gpu_id << '\n';
        std::cout << "snapshot_digest=" << fingerprint.snapshot_digest << '\n';
        std::cout << "firmware_anchor=" << (fingerprint.has_firmware_anchor ? "yes" : "no") << '\n';
        std::cout << "physical_gpu_anchor=" << (fingerprint.has_physical_gpu_anchor ? "yes" : "no") << '\n';
        std::cout << "component_count=" << fingerprint.components.size() << '\n';
        for (const auto& component : fingerprint.components) {
            std::cout
                << "component=" << component.kind
                << ",stability=" << component.stability
                << ",digest=" << component.digest
                << '\n';
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "fingerprint probe failed: " << error.what() << '\n';
        return 1;
    }
}
