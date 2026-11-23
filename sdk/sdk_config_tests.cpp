#include "rageauth_loader_gateway_v2.hpp"

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <type_traits>

static_assert(
    !std::is_copy_constructible_v<
        rageauth_loader_gateway_v2::ArtifactTicket
    >
);
static_assert(
    !std::is_copy_constructible_v<
        rageauth_loader_gateway_v2::DownloadedFile
    >
);
static_assert(
    std::is_nothrow_move_constructible_v<
        rageauth_loader_gateway_v2::DownloadedFile
    >
);
static_assert(
    std::is_nothrow_move_constructible_v<
        rageauth_loader_gateway_v2::ArtifactTicket
    >
);

namespace {

rageauth_loader_gateway_v2::Config base_config() {
    rageauth_loader_gateway_v2::Config config{};
    config.gateway_url = "https://api.example.test/loader-gateway";
    config.application_id = "00000000-0000-4000-8000-000000000003";
    config.loader_version = "2.0.0-test";
    config.server_signing_key_id = "test-ed25519";
    config.server_signing_public_key =
        "MXOLkW7lMt7p4tjYJpQgDJ05aI7iNxbfauciArtX65k";
    config.pinned_public_key_sha256 =
        "sha256//" + std::string(43, 'A') + "=";
    config.auto_presence_heartbeat = false;
    return config;
}

const std::string test_ca_pem =
    "-----BEGIN CERTIFICATE-----\n"
    "QUJD\n"
    "-----END CERTIFICATE-----\n";

void expect_rejected(
    const std::string& name,
    const std::function<void(rageauth_loader_gateway_v2::Config&)>& mutate
) {
    auto config = base_config();
    mutate(config);
    try {
        rageauth_loader_gateway_v2::Client client(std::move(config));
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error(name + " was not rejected");
}

void expect_accepted(
    const std::string& name,
    const std::function<void(rageauth_loader_gateway_v2::Config&)>& mutate
) {
    auto config = base_config();
    mutate(config);
    try {
        rageauth_loader_gateway_v2::Client client(std::move(config));
    } catch (const std::exception& error) {
        throw std::runtime_error(name + " was rejected: " + error.what());
    }
}

void require_http_only_libcurl() {
    const curl_version_info_data* version =
        curl_version_info(CURLVERSION_NOW);
    if (version == nullptr || version->protocols == nullptr) {
        throw std::runtime_error("libcurl protocol inventory is unavailable");
    }
    for (
        const char* const* protocol = version->protocols;
        *protocol != nullptr;
        ++protocol
    ) {
        const std::string name(*protocol);
        if (name != "http" && name != "https") {
            throw std::runtime_error(
                "release libcurl exposes an unnecessary protocol: " + name
            );
        }
    }
}

void require_revocation_best_effort_support() {
    CURL* handle = curl_easy_init();
    if (handle == nullptr) {
        throw std::runtime_error("libcurl handle initialization failed");
    }
    const CURLcode result = curl_easy_setopt(
        handle,
        CURLOPT_SSL_OPTIONS,
        CURLSSLOPT_REVOKE_BEST_EFFORT
    );
    curl_easy_cleanup(handle);
    if (result != CURLE_OK) {
        throw std::runtime_error(
            "libcurl cannot enforce best-effort certificate revocation checks"
        );
    }
}

void require_membership_duration_formatting() {
    using rageauth_loader_gateway_v2::MembershipInfo;
    using rageauth_loader_gateway_v2::format_license_time;

    const std::string expiry = "2030-01-02T03:04:05.000Z";
    if (format_license_time(MembershipInfo{true, false, expiry, 61}) !=
        "1 minute (expires " + expiry + ")") {
        throw std::runtime_error("finite membership duration is inaccurate");
    }
    if (format_license_time(MembershipInfo{true, false, expiry, -1}) !=
        "Expires " + expiry) {
        throw std::runtime_error(
            "legacy membership expiry fallback is inaccurate"
        );
    }
    if (format_license_time(MembershipInfo{true, true, "", -1}) !=
        "Lifetime") {
        throw std::runtime_error("lifetime membership formatting is inaccurate");
    }
}

void require_unsafe_user_variable_names_are_rejected_locally() {
    rageauth_loader_gateway_v2::Client client(base_config());
    const rageauth_loader_gateway_v2::HardwareIds hardware{};
    for (const std::string name : {
             std::string("."),
             std::string(".."),
             std::string("nested/name"),
             std::string("nested\\name"),
         }) {
        try {
            client.set_user_variable(name, "value", hardware);
        } catch (const rageauth_loader_gateway_v2::GatewayError& error) {
            if (error.code() == "user_variable_invalid") {
                continue;
            }
            throw;
        }
        throw std::runtime_error(
            "unsafe user-variable name was not rejected locally"
        );
    }
}

void require_noncanonical_file_ids_are_rejected_locally() {
    rageauth_loader_gateway_v2::Client client(base_config());
    const rageauth_loader_gateway_v2::HardwareIds hardware{};
    for (const std::string file_id : {
             std::string("00000000-0000-4000-8000-0000000000AA"),
             std::string("../00000000-0000-4000-8000-000000000099"),
             std::string("00000000-0000-0000-0000-000000000000"),
         }) {
        try {
            static_cast<void>(client.download_file(file_id, hardware));
        } catch (const std::invalid_argument&) {
            continue;
        }
        throw std::runtime_error(
            "noncanonical File ID was not rejected locally"
        );
    }
}

}  // namespace

int main() {
    try {
        require_http_only_libcurl();
        require_revocation_best_effort_support();
        require_membership_duration_formatting();
        require_unsafe_user_variable_names_are_rejected_locally();
        require_noncanonical_file_ids_are_rejected_locally();
        expect_accepted("valid HTTPS configuration", [](auto&) {});
        expect_accepted("two-pin rotation set", [](auto& config) {
            config.pinned_public_key_sha256 =
                "sha256//" + std::string(43, 'A') + "=;" +
                "sha256//" + std::string(42, 'B') + "A=";
        });
        expect_accepted("secondary Ed25519 verification key", [](auto& config) {
            config.secondary_server_signing_key_id = "next-ed25519";
            config.secondary_server_signing_public_key =
                "5EYa-L4DeIsCfW17oA2H735KoS7cIfcTmHUZtlYDRX0";
        });
        expect_accepted("explicit loopback test mode", [](auto& config) {
            config.gateway_url = "http://127.0.0.1:18080/test";
            config.allow_insecure_http = true;
            config.require_tls_public_key_pin = false;
            config.pinned_public_key_sha256.clear();
        });
        expect_accepted("canonical IPv4 HTTPS gateway", [](auto& config) {
            config.gateway_url = "https://192.0.2.10:443/loader-gateway";
            config.trusted_ca_pem = test_ca_pem;
        });
        expect_accepted("bracketed IPv6 HTTPS gateway", [](auto& config) {
            config.gateway_url =
                "https://[2001:db8:0:1::10]:443/loader-gateway";
            config.trusted_ca_pem = test_ca_pem;
        });
        expect_accepted("root HTTPS gateway", [](auto& config) {
            config.gateway_url = "https://api.example.test/";
        });
        expect_accepted("punycode hostname", [](auto& config) {
            config.gateway_url =
                "https://xn--rageauth-example-2ib.test/loader-gateway";
        });

        expect_rejected("lookalike loopback host", [](auto& config) {
            config.gateway_url = "http://127.0.0.1.evil.test";
            config.allow_insecure_http = true;
            config.require_tls_public_key_pin = false;
            config.pinned_public_key_sha256.clear();
        });
        expect_rejected("implicit loopback HTTP", [](auto& config) {
            config.gateway_url = "http://127.0.0.1:18080";
            config.allow_insecure_http = false;
            config.require_tls_public_key_pin = false;
            config.pinned_public_key_sha256.clear();
        });
        expect_rejected("production pin disable", [](auto& config) {
            config.require_tls_public_key_pin = false;
        });
        expect_rejected("IP gateway without private CA bundle", [](auto& config) {
            config.gateway_url = "https://192.0.2.10:443/loader-gateway";
        });
        expect_rejected("malformed private CA bundle", [](auto& config) {
            config.trusted_ca_pem = "not-a-pem-certificate";
        });
        expect_rejected("private CA in loopback HTTP mode", [](auto& config) {
            config.gateway_url = "http://127.0.0.1:18080/test";
            config.allow_insecure_http = true;
            config.require_tls_public_key_pin = false;
            config.pinned_public_key_sha256.clear();
            config.trusted_ca_pem = test_ca_pem;
        });
        expect_rejected("malformed pin", [](auto& config) {
            config.pinned_public_key_sha256 = "sha256//not-a-sha256-pin";
        });
        expect_rejected("invalid Ed25519 point", [](auto& config) {
            config.server_signing_public_key = std::string(43, 'A');
        });
        expect_rejected("loader version with whitespace", [](auto& config) {
            config.loader_version = "2.0.0 beta";
        });
        expect_rejected("oversized loader version", [](auto& config) {
            config.loader_version = std::string(33, 'a');
        });
        expect_rejected("incomplete secondary signing key", [](auto& config) {
            config.secondary_server_signing_key_id = "next-ed25519";
        });
        expect_rejected("duplicate signing key ID", [](auto& config) {
            config.secondary_server_signing_key_id =
                config.server_signing_key_id;
            config.secondary_server_signing_public_key =
                std::string(42, 'B') + "A";
        });
        expect_rejected("URL credentials", [](auto& config) {
            config.gateway_url = "https://user@example.test/gateway";
        });
        expect_rejected("URL query", [](auto& config) {
            config.gateway_url = "https://api.example.test/gateway?redirect=1";
        });
        expect_rejected("path traversal", [](auto& config) {
            config.gateway_url = "https://api.example.test/a/../gateway";
        });
        expect_rejected("terminal path traversal", [](auto& config) {
            config.gateway_url = "https://api.example.test/gateway/..";
        });
        expect_rejected("encoded path traversal", [](auto& config) {
            config.gateway_url =
                "https://api.example.test/%2e%2e/gateway";
        });
        expect_rejected("encoded path separator", [](auto& config) {
            config.gateway_url =
                "https://api.example.test/loader%2fgateway";
        });
        expect_rejected("duplicate path separator", [](auto& config) {
            config.gateway_url =
                "https://api.example.test/loader//gateway";
        });
        expect_rejected("empty DNS label", [](auto& config) {
            config.gateway_url =
                "https://api..example.test/loader-gateway";
        });
        expect_rejected("leading DNS label hyphen", [](auto& config) {
            config.gateway_url =
                "https://-api.example.test/loader-gateway";
        });
        expect_rejected("trailing DNS label hyphen", [](auto& config) {
            config.gateway_url =
                "https://api-.example.test/loader-gateway";
        });
        expect_rejected("trailing DNS dot", [](auto& config) {
            config.gateway_url =
                "https://api.example.test./loader-gateway";
        });
        expect_rejected("noncanonical IPv4 literal", [](auto& config) {
            config.gateway_url =
                "https://127.000.0.1/loader-gateway";
        });
        expect_rejected("out-of-range IPv4 literal", [](auto& config) {
            config.gateway_url =
                "https://127.0.0.999/loader-gateway";
        });
        expect_rejected("malformed bracketed IPv6", [](auto& config) {
            config.gateway_url =
                "https://[2001:db8::gg]/loader-gateway";
        });
        expect_rejected("IPv6 zone identifier", [](auto& config) {
            config.gateway_url =
                "https://[fe80::1%25eth0]/loader-gateway";
        });
        expect_rejected("unbracketed IPv6", [](auto& config) {
            config.gateway_url =
                "https://2001:db8::1/loader-gateway";
        });
        expect_rejected("zero port", [](auto& config) {
            config.gateway_url =
                "https://api.example.test:0/loader-gateway";
        });
        expect_rejected("out-of-range port", [](auto& config) {
            config.gateway_url =
                "https://api.example.test:65536/loader-gateway";
        });
        expect_rejected("Unicode hostname", [](auto& config) {
            config.gateway_url =
                "https://api.ex\xC3\xA4mple.test/loader-gateway";
        });
        expect_rejected("short session rotation window", [](auto& config) {
            config.session_rotation_window_seconds = 4;
        });
        expect_rejected("long session rotation window", [](auto& config) {
            config.session_rotation_window_seconds = 301;
        });
        expect_rejected("zero login retries", [](auto& config) {
            config.login_retry_attempts = 0;
        });
        expect_rejected("excess login retries", [](auto& config) {
            config.login_retry_attempts = 4;
        });
        expect_rejected("zero session rotation retries", [](auto& config) {
            config.session_rotation_retry_attempts = 0;
        });
        expect_rejected("excess session rotation retries", [](auto& config) {
            config.session_rotation_retry_attempts = 6;
        });
        expect_rejected("undersized context file limit", [](auto& config) {
            config.max_context_file_bytes = 1023;
        });
        expect_rejected("oversized context file limit", [](auto& config) {
            config.max_context_file_bytes = 64ULL * 1024ULL * 1024ULL + 1;
        });

        const rageauth_loader_gateway_v2::GatewayError missing_license(
            403,
            "Invalid license or session.",
            "license_not_found",
            "",
            "",
            "req_test_123"
        );
        if (
            missing_license.user_code() != "RA2-101" ||
            missing_license.user_title() != "License not found" ||
            missing_license.retryable() ||
            missing_license.support_id() != "req_test_123" ||
            missing_license.display_message().find("req_test_123") ==
                std::string::npos
        ) {
            throw std::runtime_error(
                "license error guidance contract is invalid"
            );
        }

        const rageauth_loader_gateway_v2::GatewayError loader_update(
            423,
            "Scheduled maintenance",
            "loader_update_required",
            "Maintenance",
            "Scheduled maintenance"
        );
        if (
            loader_update.user_code() != "RA2-001" ||
            loader_update.user_title() != "Maintenance" ||
            loader_update.user_explanation() != "Scheduled maintenance" ||
            !loader_update.retryable()
        ) {
            throw std::runtime_error(
                "loader status guidance contract is invalid"
            );
        }

        const rageauth_loader_gateway_v2::GatewayError frozen_license(
            403,
            "Invalid license or session.",
            "license_frozen"
        );
        if (
            frozen_license.user_code() != "RA2-102" ||
            frozen_license.user_title() != "License inactive" ||
            frozen_license.retryable()
        ) {
            throw std::runtime_error(
                "frozen license guidance contract is invalid"
            );
        }

        const rageauth_loader_gateway_v2::GatewayError device_policy(
            403,
            "Invalid license or session.",
            "device_attestation_invalid"
        );
        if (
            device_policy.user_code() != "RA2-108" ||
            device_policy.retryable()
        ) {
            throw std::runtime_error(
                "device security guidance contract is invalid"
            );
        }

        const rageauth_loader_gateway_v2::MembershipInfo timed_membership{
            true,
            false,
            "2026-08-10T12:00:00.000Z",
            90061
        };
        if (
            rageauth_loader_gateway_v2::format_license_time(
                timed_membership
            ) !=
            "1 day 1 hour 1 minute (expires 2026-08-10T12:00:00.000Z)"
        ) {
            throw std::runtime_error(
                "license duration formatting contract is invalid"
            );
        }

        std::cout << "SDK_CONFIG_TESTS_OK\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
