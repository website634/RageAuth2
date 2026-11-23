#include "rageauth_loader_gateway_v2.hpp"
#include "rageauth_build_config.hpp"

#include <curl/curl.h>

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

class CurlRuntime {
public:
    CurlRuntime() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw std::runtime_error("curl initialization failed");
        }
    }

    ~CurlRuntime() {
        curl_global_cleanup();
    }
};

bool allow_insecure_loopback_test_http() {
#ifdef _WIN32
    char* value = nullptr;
    size_t value_size = 0;
    if (
        _dupenv_s(
            &value,
            &value_size,
            "RAGEAUTH_V2_INTEROP_TEST_HTTP"
        ) != 0
    ) {
        return false;
    }
    const bool enabled = value != nullptr && std::string(value) == "1";
    std::free(value);
    return enabled;
#else
    const char* value = std::getenv("RAGEAUTH_V2_INTEROP_TEST_HTTP");
    return value != nullptr && std::string(value) == "1";
#endif
}

std::string loopback_test_loader_version() {
#ifdef _WIN32
    char* value = nullptr;
    size_t value_size = 0;
    if (
        _dupenv_s(
            &value,
            &value_size,
            "RAGEAUTH_V2_INTEROP_TEST_LOADER_VERSION"
        ) != 0
    ) {
        return {};
    }
    const std::string result = value != nullptr ? value : "";
    std::free(value);
    return result;
#else
    const char* value =
        std::getenv("RAGEAUTH_V2_INTEROP_TEST_LOADER_VERSION");
    return value != nullptr ? value : "";
#endif
}

rageauth_loader_gateway_v2::HardwareIds fixture_hardware(
    const std::string& application_id
) {
    rageauth_device_key::DeviceKey device_key(application_id);
    const auto device_identity = device_key.public_identity();
    const auto fingerprint = rageauth_device_fingerprint::build(
        {
            {
                "device_key_anchor",
                device_identity.key_id,
                100
            },
            {
                "smbios_system_uuid",
                "00112233445566778899AABBCCDDEEFF",
                100
            }
        },
        {
            {
                "gpu_vendor_uuid",
                "GPU-11111111-2222-3333-4444-555555555555",
                100
            },
            {
                "gpu_hardware",
                "PCI-VEN-10DE-DEV-2684-SUBSYS-12345678",
                80
            }
        }
    );
    return {
        fingerprint.machine_id,
        fingerprint.gpu_id,
        fingerprint.snapshot_digest,
        fingerprint.components,
    };
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 6 && argc != 7 && argc != 8) {
        std::cerr << "usage: v2_interop_client <url> <app-id> <key-id> <public-key> <license> [full|status|status-update|loader-control-block|login|session|context|file-download|user-variables|inventory|extended-inventory|maintenance-restart-decline|sink-reentry|artifact-callback] [file-id]\n";
        return 2;
    }

    try {
        const std::string mode = argc >= 7 ? argv[6] : "full";
        if (
            mode != "full" &&
            mode != "status" &&
            mode != "status-update" &&
            mode != "loader-control-block" &&
            mode != "login" &&
            mode != "session" &&
            mode != "context" &&
            mode != "file-download" &&
            mode != "user-variables" &&
            mode != "inventory" &&
            mode != "extended-inventory" &&
            mode != "maintenance-restart-decline" &&
            mode != "sink-reentry" &&
            mode != "artifact-callback"
        ) {
            throw std::invalid_argument(
                "interop mode must be full, status, status-update, loader-control-block, login, session, context, file-download, user-variables, inventory, extended-inventory, maintenance-restart-decline, sink-reentry, or artifact-callback"
            );
        }
        if ((mode == "file-download") != (argc == 8)) {
            throw std::invalid_argument(
                "file-download mode requires exactly one File ID argument"
            );
        }
        CurlRuntime curl;
        rageauth_loader_gateway_v2::Config config{};
        config.gateway_url = argv[1];
        config.application_id = argv[2];
        config.server_signing_key_id = argv[3];
        config.server_signing_public_key = argv[4];
        config.pinned_public_key_sha256 = RAGEAUTH_V2_TLS_SPKI_PIN;
        config.trusted_ca_pem = RAGEAUTH_V2_TLS_CA_PEM;
        config.loader_version = RAGEAUTH_V2_LOADER_VERSION;
        config.allow_insecure_http = allow_insecure_loopback_test_http();
        config.require_tls_public_key_pin = !config.allow_insecure_http;
        if (config.allow_insecure_http) {
            config.pinned_public_key_sha256.clear();
            config.trusted_ca_pem.clear();
            const std::string test_loader_version =
                loopback_test_loader_version();
            if (!test_loader_version.empty()) {
                config.loader_version = test_loader_version;
            }
        }
        config.auto_presence_heartbeat = false;
        config.auto_rotate_session = true;
        config.require_encrypted_responses = true;
        config.enable_user_confirmed_maintenance_restart =
            mode == "maintenance-restart-decline";
        if (mode == "inventory") {
            config.hardware_inventory_provider = [] {
                rageauth_hardware_inventory::Inventory inventory;
                inventory.consent_version = "interop-privacy-v1";
                inventory.items.push_back({
                    "baseboard",
                    "board_0",
                    "serial_number",
                    "CPP-INVENTORY-SERIAL-42",
                    true,
                    "smbios"
                });
                inventory.items.push_back({
                    "system",
                    "system",
                    "manufacturer",
                    "RageAuth Test",
                    false,
                    "smbios"
                });
                return inventory;
            };
        } else if (mode == "extended-inventory") {
            config.hardware_inventory_provider = [] {
                rageauth_hardware_inventory::Inventory inventory;
                inventory.consent_version = "interop-privacy-v2";
                for (size_t index = 0; index < 512; ++index) {
                    const std::string number = std::to_string(index);
                    const std::string instance =
                        "app_" +
                        std::string(4 - number.size(), '0') +
                        number;
                    inventory.items.push_back({
                        "application",
                        instance,
                        "summary",
                        "name=CPP Diagnostic Application " + number +
                            " | version=1.2.3 | publisher=Example | " +
                            "scope=machine_x64 | padding=" +
                            std::string(160, 'x'),
                        false,
                        "uninstall_registry"
                    });
                }
                inventory.items.push_back({
                    "application",
                    "summary",
                    "reported_count",
                    "512",
                    false,
                    "uninstall_registry"
                });
                inventory.items.push_back({
                    "network",
                    "adapter_0",
                    "dns_servers",
                    "192.0.2.53,2001:db8::53",
                    false,
                    "ip_helper"
                });
                inventory.items.push_back({
                    "security",
                    "platform",
                    "tpm_2_0_available",
                    "true",
                    false,
                    "tbs"
                });
                inventory.items.push_back({
                    "time_sync",
                    "windows_time",
                    "configured_and_running",
                    "true",
                    false,
                    "service_control"
                });
                return inventory;
            };
        }

        rageauth_loader_gateway_v2::Client client(std::move(config));
        const auto hardware = fixture_hardware(argv[2]);
        const auto status = client.check_loader_status();
        if (mode == "status-update" || mode == "loader-control-block") {
            if (
                !status.success ||
                status.status != "update" ||
                status.title.empty() ||
                status.message.empty()
            ) {
                throw std::runtime_error(
                    "signed loader update status was invalid"
                );
            }
            if (mode == "loader-control-block") {
                try {
                    static_cast<void>(client.login(argv[5], hardware));
                } catch (
                    const rageauth_loader_gateway_v2::GatewayError& error
                ) {
                    if (
                        error.code() != "loader_update_required" ||
                        error.user_title() != status.title ||
                        error.user_explanation() != status.message
                    ) {
                        throw std::runtime_error(
                            "loader-control error did not preserve the signed display text"
                        );
                    }
                    std::cout << "V2_CPP_LOADER_CONTROL_BLOCK_OK\n";
                    return 0;
                }
                throw std::runtime_error(
                    "loader login was accepted while Loader Control was in update mode"
                );
            }
            std::cout << "V2_CPP_STATUS_UPDATE_OK\n";
            std::cout << "title=" << status.title << '\n';
            std::cout << "message=" << status.message << '\n';
            return 0;
        }
        if (!status.success || status.status != "online") {
            throw std::runtime_error("signed loader status was not online");
        }
        if (mode == "status") {
            std::cout << "V2_CPP_STATUS_OK\n";
            return 0;
        }

        const auto login = client.login(argv[5], hardware);
        if (!login.success) {
            throw std::runtime_error("signed login failed");
        }
        if (mode == "login") {
            std::cout << "V2_CPP_LOGIN_OK\n";
            return 0;
        }
        if (mode == "inventory") {
            std::cout << "V2_CPP_INVENTORY_OK\n";
            return 0;
        }
        if (mode == "extended-inventory") {
            std::cout << "V2_CPP_EXTENDED_INVENTORY_OK\n";
            return 0;
        }
        const auto session = client.check_session(hardware);
        if (!session.success || !session.membership.is_active) {
            throw std::runtime_error("encrypted session check failed");
        }
        if (mode == "session") {
            std::cout << "V2_CPP_SESSION_OK\n";
            return 0;
        }
        const auto context = client.fetch_context(hardware);
        if (
            !context.success ||
            context.application_id != argv[2] ||
            context.application_name.empty() ||
            context.user_id.empty() ||
            context.username.empty() ||
            !context.membership.is_active ||
            context.server_time.empty()
        ) {
            throw std::runtime_error("encrypted application context failed");
        }
        if (mode == "context") {
            std::cout << "V2_CPP_CONTEXT_OK\n";
            return 0;
        }
        if (mode == "file-download") {
            const std::string file_id = argv[7];
            const auto listed = std::find_if(
                context.files.begin(),
                context.files.end(),
                [&file_id](const auto& file) {
                    return file.id == file_id;
                }
            );
            if (listed == context.files.end()) {
                throw std::runtime_error(
                    "File ID was not listed in authenticated context"
                );
            }
            size_t sink_calls = 0;
            size_t downloaded_bytes = 0;
            client.download_file_to(
                file_id,
                hardware,
                [&](const auto& metadata, const unsigned char* data, size_t size) {
                    if (!data || size == 0 ||
                        metadata.file_id != file_id ||
                        metadata.name != listed->name ||
                        metadata.mime_type != listed->mime_type ||
                        metadata.size_bytes != size ||
                        metadata.sha256.size() != 64) {
                        throw std::runtime_error(
                            "Verified File ID callback metadata was invalid"
                        );
                    }
                    sink_calls += 1;
                    downloaded_bytes = size;
                }
            );
            if (sink_calls != 1 || downloaded_bytes == 0) {
                throw std::runtime_error(
                    "Verified File ID callback was not invoked exactly once"
                );
            }
            std::cout << "V2_CPP_FILE_DOWNLOAD_OK\n";
            std::cout << "file_id=" << file_id << '\n';
            std::cout << "bytes=" << downloaded_bytes << '\n';
            return 0;
        }
        if (mode == "user-variables") {
            const std::string name = "cpp_interop_preference";
            const std::string value = "encrypted-session-value";
            const auto updated = client.set_user_variable(
                name,
                value,
                hardware
            );
            if (updated.name != name || updated.value != value) {
                throw std::runtime_error("user-variable update failed");
            }
            const auto fetched = client.get_user_variable(name, hardware);
            if (fetched.name != name || fetched.value != value) {
                throw std::runtime_error("user-variable fetch failed");
            }
            std::cout << "V2_CPP_USER_VARIABLES_OK\n";
            return 0;
        }
        if (mode == "maintenance-restart-decline") {
            const auto presence = client.heartbeat(hardware);
            if (
                !presence.maintenance_restart.available ||
                presence.maintenance_restart.command_id.empty()
            ) {
                throw std::runtime_error(
                    "signed maintenance restart command was not delivered"
                );
            }
            const auto resolution = client.resolve_maintenance_restart(
                presence.maintenance_restart,
                false,
                hardware
            );
            if (
                !resolution.success ||
                resolution.user_approved ||
                resolution.restart_scheduled ||
                resolution.state != "declined"
            ) {
                throw std::runtime_error(
                    "maintenance restart decline failed closed"
                );
            }
            std::cout << "V2_CPP_MAINTENANCE_RESTART_DECLINED\n";
            return 0;
        }
        if (mode == "artifact-callback") {
            const auto protected_result =
                client.protected_action(hardware);
            size_t sink_calls = 0;
            bool digest_rejected = false;
            try {
                client.download_artifact_to(
                    protected_result.value("artifact_ticket", ""),
                    hardware,
                    [&sink_calls](const unsigned char*, size_t) {
                        sink_calls += 1;
                    }
                );
            } catch (
                const rageauth_loader_gateway_v2::GatewayError& error
            ) {
                if (error.code() != "artifact_hash_mismatch") {
                    throw;
                }
                digest_rejected = true;
            }
            if (!digest_rejected || sink_calls != 0) {
                throw std::runtime_error(
                    "unverified artifact bytes reached the public sink"
                );
            }
            std::cout << "V2_CPP_UNVERIFIED_SINK_BLOCKED\n";
            return 0;
        }
        if (mode == "sink-reentry") {
            const auto protected_result =
                client.protected_action(hardware);
            bool reentry_rejected = false;
            size_t sink_calls = 0;
            client.download_artifact_to(
                protected_result.value("artifact_ticket", ""),
                hardware,
                [&](const unsigned char* chunk, size_t chunk_size) {
                    sink_calls += 1;
                    if (!chunk || chunk_size == 0) {
                        throw std::runtime_error(
                            "streamed artifact chunk was empty"
                        );
                    }
                    if (reentry_rejected) {
                        return;
                    }
                    try {
                        (void)client.check_session(hardware);
                        throw std::runtime_error(
                            "artifact sink client reentry was accepted"
                        );
                    } catch (
                        const rageauth_loader_gateway_v2::GatewayError&
                            error
                    ) {
                        if (error.code() != "artifact_sink_reentry") {
                            throw;
                        }
                        reentry_rejected = true;
                    }
                }
            );
            if (!reentry_rejected) {
                throw std::runtime_error(
                    "artifact sink client reentry was not exercised"
                );
            }
            if (sink_calls != 1) {
                throw std::runtime_error(
                    "verified artifact sink was invoked more than once"
                );
            }
            client.logout(hardware);
            std::cout << "V2_CPP_SINK_REENTRY_OK\n";
            return 0;
        }
        const auto rotated = client.rotate_session(hardware);
        if (!rotated.success) {
            throw std::runtime_error("signed session rotation failed");
        }
        const auto rotated_session = client.check_session(hardware);
        if (!rotated_session.success || !rotated_session.membership.is_active) {
            throw std::runtime_error("rotated encrypted session check failed");
        }

        const auto artifact_ticket = client.request_artifact(hardware);
        auto artifact = client.download_artifact(
            artifact_ticket,
            hardware
        );
        if (artifact.empty() ||
            artifact_ticket.artifact_id.empty() ||
            artifact_ticket.artifact_sha256.size() != 64) {
            throw std::runtime_error("protected artifact download failed");
        }
        const auto streamed_result = client.protected_action(hardware);
        size_t streamed_bytes = 0;
        size_t streamed_calls = 0;
        client.download_artifact_to(
            streamed_result.value("artifact_ticket", ""),
            hardware,
            [&streamed_bytes, &streamed_calls](
                const unsigned char* chunk,
                size_t chunk_size
            ) {
                if (!chunk || chunk_size == 0) {
                    throw std::runtime_error(
                        "streamed artifact chunk was empty"
                    );
                }
                streamed_calls += 1;
                streamed_bytes += chunk_size;
            }
        );
        if (streamed_calls != 1 ||
            streamed_bytes != artifact.size()) {
            sodium_memzero(artifact.data(), artifact.size());
            throw std::runtime_error(
                "streamed artifact size did not match"
            );
        }
        sodium_memzero(artifact.data(), artifact.size());
        client.logout(hardware);
        std::cout << "V2_CPP_INTEROP_OK\n";
        return 0;
    } catch (const rageauth_loader_gateway_v2::GatewayError& error) {
        std::cerr << error.code() << ": " << error.what() << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
