#include "rageauth_device_fingerprint.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace rdf = rageauth_device_fingerprint;

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void normalization_tests() {
    require(
        rdf::testing::normalize_identifier("  pci\\ven_10de & dev_2684  ") ==
            "PCI-VEN-10DE-DEV-2684",
        "identifier normalization is not deterministic"
    );
    require(rdf::testing::is_placeholder("To be filled by O.E.M."), "OEM placeholder was accepted");
    require(rdf::testing::is_placeholder("0000-0000"), "all-zero placeholder was accepted");
    require(!rdf::testing::is_placeholder("Board-7F31A92"), "valid serial was rejected");
}

void legacy_v1_compatibility_tests() {
    const auto fingerprint = rdf::derive_legacy_v1(
        "machine-guid-a",
        "LegacyUser",
        "LEGACY-PC",
        {
            {"GPU B", "PCI\\VEN_1002&DEV_744C"},
            {"GPU A", "PCI\\VEN_10DE&DEV_2684"},
        }
    );
    require(
        fingerprint.machine_id ==
            "hw_773f5d5c67d93837f4ebc79c1aadc1f1899a033eeb862be4c93cfcc4ddff9233",
        "legacy V1 machine formula drifted"
    );
    require(
        fingerprint.gpu_id ==
            "gpu_276720bc77a8af7a43baebaa8a87fc684e9c5e9744bf493f1391ed26a74aa8f2",
        "legacy V1 GPU formula or ordering drifted"
    );
}

void restart_and_order_tests() {
    const std::vector<rdf::RawComponent> machine_a = {
        {"machine_guid", "install-a", 60},
        {"baseboard_serial", "board-7f31a92", 95},
        {"smbios_system_uuid", "00112233445566778899aabbccddeeff", 100},
        {"system_product", "Example Model", 20}
    };
    const std::vector<rdf::RawComponent> machine_reordered = {
        {"system_product", "Example Model", 20},
        {"smbios_system_uuid", "00112233445566778899AABBCCDDEEFF", 100},
        {"baseboard_serial", "BOARD-7F31A92", 95},
        {"machine_guid", "install-a", 60}
    };
    const std::vector<rdf::RawComponent> gpu_a = {
        {"gpu_description", "Example GPU driver name", 15},
        {"gpu_hardware", "PCI\\VEN_10DE&DEV_2684&SUBSYS_12345678&REV_A1", 80},
        {"gpu_instance", "PCI\\VEN_10DE&DEV_2684\\4&ABCDEF&0&0008", 90}
    };
    const std::vector<rdf::RawComponent> gpu_reordered = {
        {"gpu_instance", "pci/ven_10de&dev_2684/4&abcdef&0&0008", 90},
        {"gpu_hardware", "PCI\\VEN_10DE&DEV_2684&SUBSYS_12345678&REV_A1", 80},
        {"gpu_description", "Example GPU driver name", 15}
    };

    const auto first = rdf::build(machine_a, gpu_a);
    const auto second = rdf::build(machine_reordered, gpu_reordered);
    require(first.machine_id == second.machine_id, "component order changed the machine ID");
    require(first.gpu_id == second.gpu_id, "component order changed the GPU ID");
    require(first.snapshot_digest == second.snapshot_digest, "component order changed the snapshot digest");
}

void benign_change_tests() {
    const std::vector<rdf::RawComponent> machine_a = {
        {"smbios_system_uuid", "00112233445566778899aabbccddeeff", 100},
        {"machine_guid", "windows-install-a", 60},
        {"memory_serial", "memory-a", 35}
    };
    const std::vector<rdf::RawComponent> machine_after_windows_reinstall = {
        {"smbios_system_uuid", "00112233445566778899aabbccddeeff", 100},
        {"machine_guid", "windows-install-b", 60},
        {"memory_serial", "memory-b", 35}
    };
    const std::vector<rdf::RawComponent> gpu_before_driver = {
        {"gpu_instance", "PCI\\VEN_1002&DEV_744C\\6&AAA&0&00000019", 90},
        {"gpu_hardware", "PCI-VEN-1002-DEV-744C-SUBSYS-0E3A1002", 80},
        {"gpu_description", "Driver label 1", 15}
    };
    const std::vector<rdf::RawComponent> gpu_after_driver = {
        {"gpu_instance", "PCI\\VEN_1002&DEV_744C\\7&BBB&0&00000019", 90},
        {"gpu_hardware", "PCI-VEN-1002-DEV-744C-SUBSYS-0E3A1002", 80},
        {"gpu_description", "Driver label 2", 15}
    };

    const auto before = rdf::build(machine_a, gpu_before_driver);
    const auto after = rdf::build(machine_after_windows_reinstall, gpu_after_driver);
    require(before.machine_id == after.machine_id, "stable firmware machine ID changed after a benign OS change");
    require(before.gpu_id == after.gpu_id, "stable GPU ID changed after a benign driver change");
    require(before.snapshot_digest != after.snapshot_digest, "diagnostic snapshot did not record changed secondary evidence");
}

void persisted_device_key_tests() {
    const std::vector<rdf::RawComponent> gpu = {
        {"gpu_hardware", "PCI-VEN-8086-DEV-56A0-SUBSYS-10288086", 80}
    };
    const auto before = rdf::build(
        {
            {"device_key_anchor", "a1b2c3d4e5f60718293a4b5c6d7e8f90", 100},
            {"machine_guid", "windows-install-a", 60}
        },
        gpu
    );
    const auto after_restart = rdf::build(
        {
            {"device_key_anchor", "A1B2C3D4E5F60718293A4B5C6D7E8F90", 100},
            {"machine_guid", "windows-install-a", 60}
        },
        gpu
    );
    const auto replacement_key = rdf::build(
        {
            {"device_key_anchor", "ffeeddccbbaa00998877665544332211", 100},
            {"machine_guid", "windows-install-a", 60}
        },
        gpu
    );
    require(
        before.machine_id == after_restart.machine_id,
        "persisted device-key HWID changed across a restart"
    );
    require(
        before.machine_id != replacement_key.machine_id,
        "device-key replacement was not detected on a fallback machine"
    );
    require(
        rdf::device_key_anchor_digest(
            "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        ) == before.components.front().digest,
        "device-key component digest does not use canonical normalization"
    );
}

void vendor_gpu_uuid_tests() {
    const std::vector<rdf::RawComponent> machine = {
        {"smbios_system_uuid", "00112233445566778899aabbccddeeff", 100}
    };
    const auto before = rdf::build(
        machine,
        {
            {"gpu_vendor_uuid", "GPU-11111111-2222-3333-4444-555555555555", 100},
            {"gpu_container_id", "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", 95},
            {"gpu_hardware", "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678", 80}
        }
    );
    const auto after_driver = rdf::build(
        machine,
        {
            {"gpu_vendor_uuid", "gpu-11111111-2222-3333-4444-555555555555", 100},
            {"gpu_container_id", "99999999-BBBB-CCCC-DDDD-EEEEEEEEEEEE", 95},
            {"gpu_hardware", "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678", 80}
        }
    );
    const auto replacement = rdf::build(
        machine,
        {
            {"gpu_vendor_uuid", "GPU-AAAAAAAA-2222-3333-4444-555555555555", 100},
            {"gpu_hardware", "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678", 80}
        }
    );
    require(
        before.gpu_id == after_driver.gpu_id,
        "immutable vendor GPU UUID changed with Windows enumeration metadata"
    );
    require(
        before.gpu_id != replacement.gpu_id,
        "same-model GPU replacement was not detected by vendor UUID"
    );
}

void stable_gpu_hardware_tests() {
    const std::vector<rdf::RawComponent> machine = {
        {"smbios_system_uuid", "00112233445566778899aabbccddeeff", 100}
    };
    const std::vector<rdf::RawComponent> gpu_before_driver = {
        {"gpu_container_id", "{A1B2C3D4-E5F6-4789-ABCD-001122334455}", 95},
        {"gpu_instance", "PCI\\VEN_10DE&DEV_2684\\4&AAA&0&0008", 90},
        {"gpu_hardware", "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678", 80}
    };
    const std::vector<rdf::RawComponent> gpu_after_driver = {
        {"gpu_container_id", "{a1b2c3d4-e5f6-4789-abcd-001122334455}", 95},
        {"gpu_instance", "PCI\\VEN_10DE&DEV_2684\\5&BBB&0&0008", 90},
        {"gpu_hardware", "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678", 80}
    };
    const std::vector<rdf::RawComponent> replacement_gpu = {
        {"gpu_container_id", "{FFEEDDCC-BBAA-4987-8123-554433221100}", 95},
        {"gpu_instance", "PCI\\VEN_10DE&DEV_2B85\\6&CCC&0&0008", 90},
        {"gpu_hardware", "PCI-VEN-10DE-DEV-2B85-SUBSYS-87654321", 80}
    };

    const auto before = rdf::build(machine, gpu_before_driver);
    const auto after_driver = rdf::build(machine, gpu_after_driver);
    const auto replacement = rdf::build(machine, replacement_gpu);
    require(
        before.gpu_id == after_driver.gpu_id,
        "stable GPU hardware identity changed with driver enumeration metadata"
    );
    require(
        before.gpu_id != replacement.gpu_id,
        "physical GPU hardware replacement was not detected"
    );
}

void component_derivation_tests() {
    const auto original = rdf::build(
        {
            {"smbios_system_uuid", "00112233445566778899aabbccddeeff", 100}
        },
        {
            {"gpu_hardware", "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678", 80}
        }
    );
    const auto derived = rdf::derive_from_components(original.components);
    require(original.machine_id == derived.machine_id, "machine component derivation drifted");
    require(original.gpu_id == derived.gpu_id, "GPU component derivation drifted");
    require(
        original.snapshot_digest == derived.snapshot_digest,
        "snapshot component derivation drifted"
    );

    auto tampered = original.components;
    tampered.front().digest[0] =
        tampered.front().digest[0] == '0' ? '1' : '0';
    const auto forged = rdf::derive_from_components(tampered);
    require(
        forged.machine_id != original.machine_id ||
            forged.gpu_id != original.gpu_id ||
            forged.snapshot_digest != original.snapshot_digest,
        "tampered components reproduced the original fingerprint"
    );
}

void real_hardware_change_tests() {
    const std::vector<rdf::RawComponent> machine_a = {
        {"smbios_system_uuid", "00112233445566778899aabbccddeeff", 100}
    };
    const std::vector<rdf::RawComponent> machine_b = {
        {"smbios_system_uuid", "ffeeddccbbaa99887766554433221100", 100}
    };
    const std::vector<rdf::RawComponent> gpu_a = {
        {"gpu_instance", "PCI\\VEN_10DE&DEV_2684\\4&AAA&0&0008", 90}
    };
    const std::vector<rdf::RawComponent> gpu_b = {
        {"gpu_instance", "PCI\\VEN_10DE&DEV_2B85\\4&BBB&0&0008", 90}
    };

    const auto original = rdf::build(machine_a, gpu_a);
    const auto changed_machine = rdf::build(machine_b, gpu_a);
    const auto changed_gpu = rdf::build(machine_a, gpu_b);
    require(original.machine_id != changed_machine.machine_id, "motherboard/system UUID change was not detected");
    require(original.gpu_id != changed_gpu.gpu_id, "physical GPU identity change was not detected");
}

void fallback_tests() {
    const std::vector<rdf::RawComponent> machine = {
        {"system_serial", "To be filled by O.E.M.", 90},
        {"machine_guid", "11111111-2222-4333-8444-555555555555", 60}
    };
    const std::vector<rdf::RawComponent> gpu = {
        {"gpu_fallback", "PCI display adapter 10DE 2684", 30}
    };
    const auto fingerprint = rdf::build(machine, gpu);
    require(fingerprint.machine_id.rfind("hw2_", 0) == 0, "machine fallback did not produce a versioned ID");
    require(fingerprint.gpu_id.rfind("gpu2_", 0) == 0, "GPU fallback did not produce a versioned ID");
    require(!fingerprint.has_firmware_anchor, "fallback was incorrectly marked as firmware anchored");
    require(!fingerprint.has_physical_gpu_anchor, "fallback was incorrectly marked as physical-GPU anchored");
}

}  // namespace

int main() {
    try {
        normalization_tests();
        legacy_v1_compatibility_tests();
        restart_and_order_tests();
        benign_change_tests();
        persisted_device_key_tests();
        vendor_gpu_uuid_tests();
        stable_gpu_hardware_tests();
        real_hardware_change_tests();
        fallback_tests();
        component_derivation_tests();
        std::cout << "device fingerprint tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "device fingerprint test failure: " << error.what() << '\n';
        return 1;
    }
}
