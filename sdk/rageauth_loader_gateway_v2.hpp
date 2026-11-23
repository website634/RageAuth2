#pragma once

#include <curl/curl.h>
#include <curl/urlapi.h>
#include <nlohmann/json.hpp>
#include <sodium.h>

#include "rageauth_device_fingerprint.hpp"
#include "rageauth_device_key.hpp"
#include "rageauth_hardware_inventory.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <iomanip>
#include <initializer_list>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace rageauth_loader_gateway_v2 {

inline constexpr size_t MAX_SESSION_REQUEST_PLAINTEXT_BYTES = 8 * 1024;
static_assert(
    ((MAX_SESSION_REQUEST_PLAINTEXT_BYTES + 2) / 3) * 4 + 512 <
        16 * 1024,
    "Encrypted session requests must fit the gateway wire limit"
);

struct HardwareIds {
    std::string hardware_id;
    std::string gpu_hardware_id;
    std::string device_snapshot_digest;
    std::vector<rageauth_device_fingerprint::Component> components;
    std::string legacy_hardware_id;
    std::string legacy_gpu_hardware_id;

    static HardwareIds collect(const std::string& application_id) {
        rageauth_device_key::DeviceKey device_key(application_id);
        const auto device_identity = device_key.public_identity();
        const auto fingerprint = rageauth_device_fingerprint::collect(
            device_identity.key_id
        );
        rageauth_device_fingerprint::LegacyV1Fingerprint legacy;
        try {
            legacy = rageauth_device_fingerprint::collect_legacy_v1();
        } catch (const std::exception&) {
            // Legacy compatibility is optional and must never block a V2 login.
        }
        return {
            fingerprint.machine_id,
            fingerprint.gpu_id,
            fingerprint.snapshot_digest,
            fingerprint.components,
            legacy.machine_id,
            legacy.gpu_id,
        };
    }
};

struct DeviceAttestationRequest {
    std::string application_id;
    std::string loader_version;
    std::string challenge_id;
    rageauth_device_key::PublicIdentity device_key;
    NCRYPT_KEY_HANDLE borrowed_device_key_handle = 0;
};

struct DeviceAttestationEvidence {
    std::string format;
    std::string statement;
    std::vector<std::string> certificate_chain;
};

using DeviceAttestationProvider =
    std::function<DeviceAttestationEvidence(
        const DeviceAttestationRequest&
    )>;

using HardwareInventoryProvider =
    std::function<rageauth_hardware_inventory::Inventory()>;

struct Config {
    std::string gateway_url;
    std::string application_id;
    std::string loader_version;
    std::string server_signing_key_id;
    std::string server_signing_public_key;
    std::string secondary_server_signing_key_id;
    std::string secondary_server_signing_public_key;
    std::string pinned_public_key_sha256;
    std::string trusted_ca_pem;
    long timeout_seconds = 15;
    long connect_timeout_seconds = 5;
    long session_rotation_window_seconds = 60;
    long server_clock_skew_seconds = 30;
    bool require_tls_public_key_pin = true;
    bool allow_insecure_http = false;
    bool allow_system_proxy = false;
    bool auto_rotate_session = true;
    size_t max_response_bytes = 512 * 1024;
    size_t max_artifact_bytes = 256 * 1024 * 1024;
    size_t max_context_file_bytes = 16 * 1024 * 1024;
    long login_retry_attempts = 3;
    long artifact_chunk_retry_attempts = 3;
    long session_rotation_retry_attempts = 3;
    bool auto_presence_heartbeat = true;
    long presence_heartbeat_seconds = 20;
    bool require_encrypted_responses = true;
    bool enable_user_confirmed_maintenance_restart = false;
    DeviceAttestationProvider device_attestation_provider;
    HardwareInventoryProvider hardware_inventory_provider;
};

struct MembershipInfo {
    bool is_active = false;
    bool is_lifetime = false;
    std::string active_until;
    long long remaining_seconds = -1;
};

inline std::string format_license_time(const MembershipInfo& membership) {
    if (!membership.is_active) {
        return "Inactive";
    }
    if (membership.is_lifetime) {
        return "Lifetime";
    }
    if (membership.remaining_seconds < 0) {
        return membership.active_until.empty()
            ? "Unavailable"
            : "Expires " + membership.active_until;
    }

    long long remaining = membership.remaining_seconds;
    const long long days = remaining / 86400;
    remaining %= 86400;
    const long long hours = remaining / 3600;
    remaining %= 3600;
    const long long minutes = remaining / 60;
    const long long seconds = remaining % 60;
    std::ostringstream output;
    const auto append_unit = [&output](
        long long value,
        const char* singular,
        const char* plural
    ) {
        if (output.tellp() > 0) {
            output << ' ';
        }
        output << value << ' ' << (value == 1 ? singular : plural);
    };
    if (days > 0) {
        append_unit(days, "day", "days");
    }
    if (hours > 0 || days > 0) {
        append_unit(hours, "hour", "hours");
    }
    if (minutes > 0 || hours > 0 || days > 0) {
        append_unit(minutes, "minute", "minutes");
    } else {
        append_unit(seconds, "second", "seconds");
    }
    if (!membership.active_until.empty()) {
        output << " (expires " << membership.active_until << ')';
    }
    return output.str();
}

struct LoginResult {
    bool success = false;
    int expires_in = 0;
    std::string expires_at;
    MembershipInfo membership;
};

struct ArtifactTicket {
    bool success = false;
    std::string ticket;
    int expires_in = 0;
    std::string artifact_id;
    std::string artifact_sha256;

    ArtifactTicket() = default;

    ArtifactTicket(
        bool success_value,
        std::string ticket_value,
        int expires_in_value,
        std::string artifact_id_value,
        std::string artifact_sha256_value
    )
        : success(success_value),
          ticket(std::move(ticket_value)),
          expires_in(expires_in_value),
          artifact_id(std::move(artifact_id_value)),
          artifact_sha256(std::move(artifact_sha256_value)) {}

    ArtifactTicket(const ArtifactTicket&) = delete;
    ArtifactTicket& operator=(const ArtifactTicket&) = delete;

    ArtifactTicket(ArtifactTicket&& other) noexcept
        : success(other.success),
          ticket(std::move(other.ticket)),
          expires_in(other.expires_in),
          artifact_id(std::move(other.artifact_id)),
          artifact_sha256(std::move(other.artifact_sha256)) {
        other.success = false;
        other.expires_in = 0;
    }

    ArtifactTicket& operator=(ArtifactTicket&& other) noexcept {
        if (this != &other) {
            wipe(ticket);
            success = other.success;
            ticket = std::move(other.ticket);
            expires_in = other.expires_in;
            artifact_id = std::move(other.artifact_id);
            artifact_sha256 = std::move(other.artifact_sha256);
            other.success = false;
            other.expires_in = 0;
        }
        return *this;
    }

    ~ArtifactTicket() {
        wipe(ticket);
    }

private:
    static void wipe(std::string& value) noexcept {
        if (!value.empty()) {
            sodium_memzero(value.data(), value.size());
            value.clear();
        }
    }
};

struct ArtifactAuthorization {
    bool success = false;
    bool authorization_consumed = false;
    std::string artifact_id;
    std::string artifact_sha256;
    long long artifact_size = 0;
    long long chunk_size = 0;
    std::string download_token;
    std::string manifest;

    ArtifactAuthorization() = default;

    ArtifactAuthorization(
        bool success_value,
        bool authorization_consumed_value,
        std::string artifact_id_value,
        std::string artifact_sha256_value,
        long long artifact_size_value,
        long long chunk_size_value,
        std::string download_token_value,
        std::string manifest_value
    )
        : success(success_value),
          authorization_consumed(authorization_consumed_value),
          artifact_id(std::move(artifact_id_value)),
          artifact_sha256(std::move(artifact_sha256_value)),
          artifact_size(artifact_size_value),
          chunk_size(chunk_size_value),
          download_token(std::move(download_token_value)),
          manifest(std::move(manifest_value)) {}

    ArtifactAuthorization(const ArtifactAuthorization&) = delete;
    ArtifactAuthorization& operator=(const ArtifactAuthorization&) = delete;

    ArtifactAuthorization(ArtifactAuthorization&& other) noexcept
        : success(other.success),
          authorization_consumed(other.authorization_consumed),
          artifact_id(std::move(other.artifact_id)),
          artifact_sha256(std::move(other.artifact_sha256)),
          artifact_size(other.artifact_size),
          chunk_size(other.chunk_size),
          download_token(std::move(other.download_token)),
          manifest(std::move(other.manifest)) {
        other.success = false;
        other.authorization_consumed = false;
        other.artifact_size = 0;
        other.chunk_size = 0;
    }

    ArtifactAuthorization& operator=(ArtifactAuthorization&& other) noexcept {
        if (this != &other) {
            wipe(download_token);
            wipe(manifest);
            success = other.success;
            authorization_consumed = other.authorization_consumed;
            artifact_id = std::move(other.artifact_id);
            artifact_sha256 = std::move(other.artifact_sha256);
            artifact_size = other.artifact_size;
            chunk_size = other.chunk_size;
            download_token = std::move(other.download_token);
            manifest = std::move(other.manifest);
            other.success = false;
            other.authorization_consumed = false;
            other.artifact_size = 0;
            other.chunk_size = 0;
        }
        return *this;
    }

    ~ArtifactAuthorization() {
        wipe(download_token);
        wipe(manifest);
    }

private:
    static void wipe(std::string& value) noexcept {
        if (!value.empty()) {
            sodium_memzero(value.data(), value.size());
            value.clear();
        }
    }
};

using ArtifactChunkSink =
    std::function<void(const unsigned char*, size_t)>;

struct SessionStatus {
    bool success = false;
    std::string user_id;
    std::string expires_at;
    MembershipInfo membership;
};

struct ContextVariable {
    std::string name;
    std::string value;
};

struct UserVariable {
    std::string name;
    std::string value;
};

struct ContextFile {
    std::string id;
    std::string name;
    std::string mime_type;
    bool is_encrypted = false;
};

struct DownloadedFileMetadata {
    std::string file_id;
    std::string name;
    std::string mime_type;
    std::string sha256;
    size_t size_bytes = 0;
};

struct DownloadedFile {
    bool success = false;
    DownloadedFileMetadata metadata;
    std::vector<unsigned char> bytes;

    DownloadedFile() = default;
    DownloadedFile(const DownloadedFile&) = delete;
    DownloadedFile& operator=(const DownloadedFile&) = delete;

    DownloadedFile(DownloadedFile&& other) noexcept
        : success(other.success),
          metadata(std::move(other.metadata)),
          bytes(std::move(other.bytes)) {
        other.success = false;
        other.metadata.size_bytes = 0;
    }

    DownloadedFile& operator=(DownloadedFile&& other) noexcept {
        if (this != &other) {
            wipe_bytes();
            success = other.success;
            metadata = std::move(other.metadata);
            bytes = std::move(other.bytes);
            other.success = false;
            other.metadata.size_bytes = 0;
        }
        return *this;
    }

    ~DownloadedFile() {
        wipe_bytes();
    }

private:
    void wipe_bytes() noexcept {
        if (!bytes.empty()) {
            sodium_memzero(bytes.data(), bytes.size());
            bytes.clear();
        }
    }
};

using ContextFileSink = std::function<void(
    const DownloadedFileMetadata&,
    const unsigned char*,
    size_t
)>;

struct ClientContext {
    bool success = false;
    std::string application_id;
    std::string application_name;
    std::vector<ContextVariable> variables;
    std::vector<ContextFile> files;
    std::string user_id;
    std::string username;
    MembershipInfo membership;
    std::string server_time;
};

struct MaintenanceRestartCommand {
    bool available = false;
    std::string command_id;
    std::string user_id;
    std::string title;
    std::string message;
    long countdown_seconds = 0;
    long long command_expires_at = 0;
    std::string manifest;
};

struct MaintenanceRestartResolution {
    bool success = false;
    bool user_approved = false;
    bool restart_scheduled = false;
    std::string state;
};

struct PresenceStatus {
    bool success = false;
    std::string presence_status;
    std::string server_time;
    long next_heartbeat_seconds = 20;
    MaintenanceRestartCommand maintenance_restart;
};

struct LoaderStatus {
    bool success = false;
    std::string status;
    std::string title;
    std::string message;
    std::string revision;
    std::string updated_at;
    std::string manifest_signature;
};

struct ErrorGuidance {
    std::string user_code;
    std::string title;
    std::string explanation;
    std::string recommended_action;
    bool retryable = false;
};

inline ErrorGuidance gateway_error_guidance(
    long status,
    const std::string& code
) {
    const auto begins_with = [&code](const char* prefix) {
        return code.rfind(prefix, 0) == 0;
    };
    const auto is_one_of = [&code](
        std::initializer_list<const char*> values
    ) {
        return std::any_of(
            values.begin(),
            values.end(),
            [&code](const char* value) { return code == value; }
        );
    };

    if (code == "loader_update_required") {
        return {
            "RA2-001",
            "Loader unavailable",
            "The loader has been paused by the service operator.",
            "Read the displayed service message, then try again after the loader is online.",
            true,
        };
    }
    if (is_one_of({
            "network_error",
            "dependency_unavailable",
            "v2_signing_unavailable",
            "http_client_init_failed"
        }) || status == 502 || status == 503 || status == 504) {
        return {
            "RA2-002",
            "Connection unavailable",
            "The loader could not establish a verified connection to RageAuth.",
            "Check internet access and the RageAuth status page, then retry.",
            true,
        };
    }
    if (is_one_of({"license_not_found", "invalid_license"})) {
        return {
            "RA2-101",
            "License not found",
            "The license does not exist for this application.",
            "Check the license exactly as issued and confirm it belongs to this application.",
            false,
        };
    }
    if (is_one_of({
            "inactive_membership",
            "membership_inactive",
            "license_inactive_or_banned",
            "license_frozen",
            "frozen_membership",
            "license_gate_frozen"
        })) {
        return {
            "RA2-102",
            "License inactive",
            "The license is expired, frozen, banned, or not active yet.",
            "Check the license status or contact the license provider.",
            false,
        };
    }
    if (code == "hwid_mismatch") {
        return {
            "RA2-103",
            "Device ID mismatch",
            "The license is bound to a different device identity.",
            "Request a Device ID reset from the license provider.",
            false,
        };
    }
    if (code == "gpu_hwid_mismatch") {
        return {
            "RA2-104",
            "GPU ID mismatch",
            "The license is bound to a different GPU identity.",
            "Request a GPU ID reset from the license provider.",
            false,
        };
    }
    if (is_one_of({"device_key_mismatch", "device_key_changed"})) {
        return {
            "RA2-105",
            "Device key mismatch",
            "The protected device key no longer matches this license binding.",
            "Request a V2 device-key reset from the license provider.",
            false,
        };
    }
    if (code == "application_mismatch") {
        return {
            "RA2-106",
            "Wrong application",
            "This loader and license belong to different RageAuth applications.",
            "Use the loader and license issued for the same application.",
            false,
        };
    }
    if (code == "loader_version_not_allowed") {
        return {
            "RA2-107",
            "Loader version unsupported",
            "This loader version is no longer accepted.",
            "Install the current loader release from the official source.",
            false,
        };
    }
    if (is_one_of({
            "device_attestation_required",
            "device_attestation_invalid",
            "device_attestation_unavailable",
            "software_device_key_rejected",
            "device_trust_policy_rejected"
        })) {
        return {
            "RA2-108",
            "Device security check failed",
            "This device did not satisfy the loader's configured security policy.",
            "Use the official loader and report the support ID if the device should be allowed.",
            code == "device_attestation_unavailable",
        };
    }
    if (status == 429 || begins_with("rate_limit")) {
        return {
            "RA2-201",
            "Too many requests",
            "RageAuth temporarily limited requests from this client.",
            "Wait before retrying; repeated rapid attempts extend the delay.",
            true,
        };
    }
    if (is_one_of({
            "session_missing",
            "session_invalid",
            "invalid_gateway_session",
            "v2_session_required",
            "session_expired",
            "session_revoked"
        }) || begins_with("session_rotation_") ||
        code == "session_signature_missing" ||
        code == "protocol_session_required") {
        return {
            "RA2-202",
            "Session expired",
            "The short-lived authenticated session is no longer valid.",
            "Enter the license again to create a new session.",
            true,
        };
    }
    if (is_one_of({"server_payload_stale", "request_timestamp_invalid"}) ||
        code.find("clock") != std::string::npos ||
        code.find("timestamp") != std::string::npos) {
        return {
            "RA2-203",
            "System time incorrect",
            "The device clock is outside the secure request window.",
            "Enable automatic Windows time synchronization, sync the clock, and retry.",
            true,
        };
    }
    if (begins_with("artifact_") || begins_with("download_") ||
        begins_with("context_file_")) {
        return {
            "RA2-301",
            "Protected file unavailable",
            "The protected download was rejected or failed integrity verification.",
            "Retry once; if it continues, report the support ID to the provider.",
            true,
        };
    }
    if (begins_with("tls_") || begins_with("server_signature_") ||
        begins_with("error_response_signature_") ||
        begins_with("loader_manifest_signature_") ||
        begins_with("login_grant_binding_") ||
        begins_with("trusted_client_") ||
        code == "session_nonce_replayed" ||
        code == "session_rotation_replayed" ||
        code == "crypto_failed") {
        return {
            "RA2-401",
            "Security verification failed",
            "RageAuth could not verify the server, response signature, or cryptographic state.",
            "Do not bypass this check. Install the official loader or report the support ID.",
            false,
        };
    }
    if (begins_with("invalid_gateway_") ||
        begins_with("preauth_") ||
        begins_with("login_challenge_response_") ||
        begins_with("session_payload_") ||
        code.find("response_invalid") != std::string::npos) {
        return {
            "RA2-402",
            "Invalid server response",
            "The server response did not match the authenticated V2 protocol.",
            "Retry once, then report the support ID if the error continues.",
            true,
        };
    }
    if (is_one_of({
            "invalid_json",
            "invalid_request",
            "invalid_request_body",
            "invalid_request_path",
            "request_too_large",
            "response_too_large",
            "unsupported_content_encoding"
        })) {
        return {
            "RA2-204",
            "Invalid request",
            "The loader request was rejected by the V2 protocol validator.",
            "Install the current official loader; report the support ID if it continues.",
            false,
        };
    }
    if (status >= 500) {
        return {
            "RA2-501",
            "RageAuth service error",
            "RageAuth could not complete the request.",
            "Retry shortly, then report the support ID if the error continues.",
            true,
        };
    }
    if (status == 401 || status == 403) {
        return {
            "RA2-502",
            "Authentication rejected",
            "RageAuth rejected the license or authenticated session.",
            "Enter the license again; report the support ID if a valid license still fails.",
            false,
        };
    }
    return {
        "RA2-599",
        "Request failed",
        "RageAuth could not complete this request safely.",
        "Retry once, then report the support ID and internal error code to the provider.",
        status == 0 || status >= 500,
    };
}

class GatewayError : public std::runtime_error {
public:
    GatewayError(
        long status_code,
        std::string message,
        std::string code = "gateway_error",
        std::string title = "",
        std::string server_message = "",
        std::string support_id = ""
    )
        : std::runtime_error(std::move(message)),
          status_code_(status_code),
          code_(std::move(code)),
          title_(std::move(title)),
          server_message_(std::move(server_message)),
          support_id_(std::move(support_id)),
          guidance_(gateway_error_guidance(status_code_, code_)) {}

    long status_code() const noexcept {
        return status_code_;
    }

    const std::string& code() const noexcept {
        return code_;
    }

    const std::string& title() const noexcept {
        return title_;
    }

    const std::string& server_message() const noexcept {
        return server_message_;
    }

    const std::string& support_id() const noexcept {
        return support_id_;
    }

    const std::string& user_code() const noexcept {
        return guidance_.user_code;
    }

    const std::string& user_title() const noexcept {
        if (code_ == "loader_update_required" && !title_.empty()) {
            return title_;
        }
        return guidance_.title;
    }

    const std::string& user_explanation() const noexcept {
        if (code_ == "loader_update_required" && !server_message_.empty()) {
            return server_message_;
        }
        return guidance_.explanation;
    }

    const std::string& recommended_action() const noexcept {
        return guidance_.recommended_action;
    }

    bool retryable() const noexcept {
        return guidance_.retryable;
    }

    std::string display_message() const {
        std::ostringstream output;
        output << '[' << user_code() << "] " << user_title() << ": "
               << user_explanation() << ' ' << recommended_action();
        if (!support_id_.empty()) {
            output << " Support ID: " << support_id_ << '.';
        }
        return output.str();
    }

private:
    long status_code_;
    std::string code_;
    std::string title_;
    std::string server_message_;
    std::string support_id_;
    ErrorGuidance guidance_;
};

class Client {
    struct ArtifactSinkScope {
        ArtifactSinkScope() {
            if (artifact_sink_active_) {
                throw GatewayError(
                    0,
                    "Artifact sink callbacks must not call the RageAuth client",
                    "artifact_sink_reentry"
                );
            }
            artifact_sink_active_ = true;
        }

        ~ArtifactSinkScope() noexcept {
            artifact_sink_active_ = false;
        }
    };

    struct SecureStringScope {
        std::string& value;

        ~SecureStringScope() noexcept {
            if (!value.empty()) {
                sodium_memzero(value.data(), value.size());
                value.clear();
            }
        }
    };

    template <typename Container>
    struct SecureBytesScope {
        Container& value;

        explicit SecureBytesScope(Container& target) noexcept : value(target) {}

        ~SecureBytesScope() noexcept {
            if (!value.empty()) {
                sodium_memzero(value.data(), value.size());
            }
        }
    };

    struct SecureStringArrayScope {
        std::array<std::string, 4>& values;

        ~SecureStringArrayScope() noexcept {
            for (auto& value : values) {
                if (!value.empty()) {
                    sodium_memzero(value.data(), value.size());
                    value.clear();
                }
            }
        }
    };

    struct SecureJsonScope {
        nlohmann::json& value;

        ~SecureJsonScope() noexcept {
            Client::secure_clear_json(value);
        }
    };

public:
    explicit Client(Config config) : config_(std::move(config)) {
        if (sodium_init() < 0) {
            throw std::runtime_error("Unable to initialize libsodium");
        }
        ensure_curl_initialized();
        trim_trailing_slash(config_.gateway_url);
        if (config_.gateway_url.empty()) {
            throw std::invalid_argument("gateway_url is required");
        }
        if (!is_uuid(config_.application_id)) {
            throw std::invalid_argument("application_id must be a UUID");
        }
        if (!is_loader_version(config_.loader_version)) {
            throw std::invalid_argument("loader_version has an invalid format");
        }
        if (!is_safe_identifier(config_.server_signing_key_id, 1, 32)) {
            throw std::invalid_argument("server_signing_key_id has an invalid format");
        }
        if (!is_base64url(
                config_.server_signing_public_key,
                crypto_sign_PUBLICKEYBYTES
            ) ||
            !is_valid_ed25519_public_key(
                config_.server_signing_public_key
            )) {
            throw std::invalid_argument("server_signing_public_key must encode 32 bytes");
        }
        const bool has_secondary_key_id =
            !config_.secondary_server_signing_key_id.empty();
        const bool has_secondary_public_key =
            !config_.secondary_server_signing_public_key.empty();
        if (has_secondary_key_id != has_secondary_public_key) {
            throw std::invalid_argument(
                "secondary server signing key ID and public key must be configured together"
            );
        }
        if (has_secondary_key_id) {
            if (!is_safe_identifier(
                    config_.secondary_server_signing_key_id,
                    1,
                    32
                ) ||
                config_.secondary_server_signing_key_id ==
                    config_.server_signing_key_id ||
                !is_base64url(
                    config_.secondary_server_signing_public_key,
                    crypto_sign_PUBLICKEYBYTES
                ) ||
                !is_valid_ed25519_public_key(
                    config_.secondary_server_signing_public_key
                )) {
                throw std::invalid_argument(
                    "secondary server signing key configuration is invalid"
                );
            }
        }
        if (!is_valid_gateway_url(config_.gateway_url)) {
            throw std::invalid_argument("gateway_url has an invalid format");
        }
        const bool https = is_https_url(config_.gateway_url);
        const bool local_http = is_local_http_url(config_.gateway_url);
        if (!https && !(local_http && config_.allow_insecure_http)) {
            throw std::invalid_argument("gateway_url must use HTTPS; loopback HTTP requires explicit test mode");
        }
        if (!local_http && !config_.require_tls_public_key_pin) {
            throw std::invalid_argument("TLS public-key pinning cannot be disabled outside local development");
        }
        if (!local_http && config_.require_tls_public_key_pin && config_.pinned_public_key_sha256.empty()) {
            throw std::invalid_argument("pinned_public_key_sha256 is required when require_tls_public_key_pin is true");
        }
        if (!local_http &&
            !is_valid_spki_pinset(config_.pinned_public_key_sha256)) {
            throw std::invalid_argument("pinned_public_key_sha256 has an invalid SHA-256 pin format");
        }
        if (!is_valid_trusted_ca_pem(config_.trusted_ca_pem)) {
            throw std::invalid_argument("trusted_ca_pem has an invalid PEM certificate bundle");
        }
        if (local_http && !config_.trusted_ca_pem.empty()) {
            throw std::invalid_argument("trusted_ca_pem cannot be used with loopback HTTP test mode");
        }
        if (!local_http &&
            is_ip_literal_gateway_url(config_.gateway_url) &&
            config_.trusted_ca_pem.empty()) {
            throw std::invalid_argument("an HTTPS IP gateway requires an explicit trusted_ca_pem bundle");
        }
        if (config_.timeout_seconds < 2 || config_.timeout_seconds > 120) {
            throw std::invalid_argument("timeout_seconds must be between 2 and 120");
        }
        if (config_.connect_timeout_seconds < 1 ||
            config_.connect_timeout_seconds > config_.timeout_seconds) {
            throw std::invalid_argument("connect_timeout_seconds must be positive and not exceed timeout_seconds");
        }
        if (config_.server_clock_skew_seconds < 5 || config_.server_clock_skew_seconds > 300) {
            throw std::invalid_argument("server_clock_skew_seconds must be between 5 and 300");
        }
        if (config_.max_response_bytes < 4096 || config_.max_response_bytes > 4 * 1024 * 1024) {
            throw std::invalid_argument("max_response_bytes must be between 4096 and 4194304");
        }
        if (config_.max_artifact_bytes < 1024 ||
            config_.max_artifact_bytes > 1024ULL * 1024ULL * 1024ULL) {
            throw std::invalid_argument(
                "max_artifact_bytes must be between 1024 and 1073741824"
            );
        }
        if (config_.max_context_file_bytes < 1024 ||
            config_.max_context_file_bytes > 64ULL * 1024ULL * 1024ULL) {
            throw std::invalid_argument(
                "max_context_file_bytes must be between 1024 and 67108864"
            );
        }
        if (
            config_.login_retry_attempts < 1 ||
            config_.login_retry_attempts > 3
        ) {
            throw std::invalid_argument(
                "login_retry_attempts must be between 1 and 3"
            );
        }
        if (
            config_.artifact_chunk_retry_attempts < 1 ||
            config_.artifact_chunk_retry_attempts > 5
        ) {
            throw std::invalid_argument(
                "artifact_chunk_retry_attempts must be between 1 and 5"
            );
        }
        if (
            config_.session_rotation_retry_attempts < 1 ||
            config_.session_rotation_retry_attempts > 5
        ) {
            throw std::invalid_argument(
                "session_rotation_retry_attempts must be between 1 and 5"
            );
        }
        if (config_.presence_heartbeat_seconds < 10 || config_.presence_heartbeat_seconds > 60) {
            throw std::invalid_argument("presence_heartbeat_seconds must be between 10 and 60");
        }
        if (config_.session_rotation_window_seconds < 5 ||
            config_.session_rotation_window_seconds > 300) {
            throw std::invalid_argument(
                "session_rotation_window_seconds must be between 5 and 300"
            );
        }
    }

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;
    Client(Client&&) = delete;
    Client& operator=(Client&&) = delete;

    ~Client() {
        std::lock_guard<std::recursive_mutex> lifecycle_lock(
            client_lifecycle_mutex_
        );
        stop_presence_heartbeat();
        clear_all_pending_maintenance_restarts();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        clear_session_secrets();
    }

    LoginResult login(std::string license, const HardwareIds& hardware) {
        SecureStringScope license_guard{license};
        for (long attempt = 1; ; ++attempt) {
            try {
                return login_once(license, hardware);
            } catch (const GatewayError& error) {
                {
                    std::lock_guard<std::recursive_mutex> lock(
                        session_mutex_
                    );
                    clear_session_secrets();
                }
                if (
                    attempt >= config_.login_retry_attempts ||
                    !is_retryable_login_failure(error)
                ) {
                    throw;
                }
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(100 * attempt)
                );
            }
        }
    }

private:
    LoginResult login_once(
        std::string license,
        const HardwareIds& hardware
    ) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lifecycle_lock(
            client_lifecycle_mutex_
        );
        struct LicenseGuard {
            std::string& value;
            ~LicenseGuard() {
                if (!value.empty()) {
                    sodium_memzero(value.data(), value.size());
                }
            }
        } license_guard{license};
        validate_hardware_ids(hardware);
        if (license.size() < 3 || license.size() > 256) {
            throw std::invalid_argument("license must be between 3 and 256 characters");
        }
        stop_presence_heartbeat();
        clear_all_pending_maintenance_restarts();
        LoginResult result;
        {
            std::lock_guard<std::recursive_mutex> lock(session_mutex_);
            clear_session_secrets();
            enforce_loader_online();

            std::array<unsigned char, crypto_kx_PUBLICKEYBYTES> client_public{};
            std::array<unsigned char, crypto_kx_SECRETKEYBYTES> client_secret{};
            SecureBytesScope client_secret_guard{client_secret};
            if (crypto_kx_keypair(client_public.data(), client_secret.data()) != 0) {
                throw GatewayError(0, "Unable to generate the ephemeral client key", "crypto_failed");
            }
            const std::string client_public_encoded = base64url_encode(
                std::vector<unsigned char>(client_public.begin(), client_public.end())
            );
            const std::string client_nonce = random_nonce();
            rageauth_device_key::DeviceKey device_key(config_.application_id);
            const auto device_identity = device_key.public_identity();
            validate_device_key_anchor(hardware, device_identity.key_id);

            nlohmann::json body = {
                {"application_id", config_.application_id},
                {"loader_version", config_.loader_version},
                {"client_nonce", client_nonce},
                {"client_public_key", client_public_encoded},
                {"device_key", device_identity_json(device_identity)},
            };
            SecureJsonScope body_guard{body};

            auto challenge_response = post_json(
                "/v2/auth/challenge",
                body,
                ""
            );
            SecureJsonScope challenge_response_guard{challenge_response.body};
            if (!has_exact_fields(challenge_response.body, {
                    "success",
                    "challenge",
                    "expires_at",
                }) ||
                !json_bool(challenge_response.body, "success") ||
                json_int64(challenge_response.body, "expires_at", -1) <=
                    current_unix_seconds()) {
                throw GatewayError(
                    0,
                    "Login challenge response schema is invalid",
                    "login_challenge_response_invalid"
                );
            }
            std::string challenge = json_string(
                challenge_response.body,
                "challenge"
            );
            SecureStringScope challenge_guard{challenge};
            auto challenge_payload = verify_compact_token(
                challenge,
                "login_challenge"
            );
            SecureJsonScope challenge_payload_guard{challenge_payload};
            verify_login_challenge(
                challenge_payload,
                client_nonce,
                client_public_encoded,
                device_identity.key_id
            );
            if (json_int64(challenge_response.body, "expires_at", -1) !=
                json_int64(challenge_payload, "expires_at", -2)) {
                throw GatewayError(
                    0,
                    "Login challenge expiry binding is invalid",
                    "login_challenge_response_invalid"
                );
            }
            const std::string challenge_id = json_string(
                challenge_payload,
                "challenge_id"
            );
            const std::string pre_auth_server_public_key = json_string(
                challenge_payload,
                "preauth_server_public_key"
            );
            auto pre_auth_key = derive_pre_auth_key(
                client_secret,
                client_nonce,
                client_public_encoded,
                pre_auth_server_public_key,
                challenge_id,
                device_identity.key_id
            );
            SecureBytesScope pre_auth_key_guard{pre_auth_key};
            const auto device_proof = device_key.sign_challenge(challenge);
            if (device_proof.identity.key_id != device_identity.key_id ||
                device_proof.identity.x != device_identity.x ||
                device_proof.identity.y != device_identity.y) {
                throw GatewayError(
                    0,
                    "The persisted device key changed during login",
                    "device_key_changed"
                );
            }
            if (config_.device_attestation_provider) {
                const auto evidence =
                    config_.device_attestation_provider({
                        config_.application_id,
                        config_.loader_version,
                        challenge_id,
                        device_proof.identity,
                        device_key.borrowed_native_handle_for_attestation(),
                    });
                validate_device_attestation_evidence(evidence);
                body["device_attestation"] = {
                    {"format", evidence.format},
                    {"statement", evidence.statement},
                    {"certificate_chain", evidence.certificate_chain},
                };
            }
            if (config_.hardware_inventory_provider) {
                auto inventory =
                    config_.hardware_inventory_provider();
                validate_hardware_inventory(inventory);
                body["hardware_inventory"] =
                    hardware_inventory_json(inventory);
            }

            body["license"] = license;
            body["hardware_id"] = hardware.hardware_id;
            body["gpu_hardware_id"] = hardware.gpu_hardware_id;
            if (!hardware.legacy_hardware_id.empty()) {
                body["legacy_hardware_id"] = hardware.legacy_hardware_id;
                body["legacy_gpu_hardware_id"] =
                    hardware.legacy_gpu_hardware_id;
            }
            body["device_snapshot_digest"] = hardware.device_snapshot_digest;
            body["components"] = components_json(hardware);
            body["challenge"] = challenge;
            body["device_key"] = device_identity_json(device_proof.identity);
            body["device_key"]["signature"] = device_proof.signature;
            nlohmann::json wire_body = {
                {"challenge", challenge},
                {"envelope", encrypt_pre_auth_payload(
                    body,
                    pre_auth_key,
                    challenge,
                    challenge_id,
                    "request"
                )},
            };
            SecureJsonScope wire_body_guard{wire_body};
            HttpResponse response;
            try {
                response = post_json("/v2/auth/login", wire_body, "");
            } catch (...) {
                clear_json_string(body, "license");
                throw;
            }
            clear_json_string(body, "license");
            SecureJsonScope response_guard{response.body};
            auto response_payload = decrypt_pre_auth_payload(
                response.body,
                pre_auth_key,
                challenge,
                challenge_id,
                "response",
                response.status
            );
            SecureJsonScope response_payload_guard{response_payload};
            const auto membership = json_object(
                response_payload,
                "membership"
            );
            const bool has_current_login_payload =
                has_exact_fields(response_payload, {
                    "success",
                    "grant",
                    "membership",
                });
            const bool has_legacy_login_payload =
                has_exact_fields(response_payload, {
                    "success",
                    "grant",
                });
            if ((!has_current_login_payload &&
                    !has_legacy_login_payload) ||
                !json_bool(response_payload, "success") ||
                json_string(response_payload, "grant").empty() ||
                (has_current_login_payload &&
                    (!has_supported_membership_fields(membership) ||
                        !valid_membership_payload(membership)))) {
                throw GatewayError(
                    response.status,
                    "Gateway returned an invalid encrypted login response",
                    "preauth_payload_invalid",
                    "",
                    "",
                    response.request_id
                );
            }
            auto grant = verify_compact_token(
                json_string(response_payload, "grant"),
                "login_grant"
            );
            SecureJsonScope grant_guard{grant};
            establish_session_from_grant(
                grant,
                hardware,
                client_nonce,
                client_public_encoded,
                client_secret,
                device_identity.key_id,
                challenge_id
            );

            MembershipInfo membership_info{
                true,
                false,
                "",
                -1,
            };
            if (has_current_login_payload) {
                membership_info = MembershipInfo{
                    json_bool(membership, "is_active"),
                    json_bool(membership, "is_lifetime"),
                    json_string(membership, "active_until"),
                    membership_remaining_seconds(membership),
                };
            }
            result = LoginResult{
                true,
                static_cast<int>(std::max<long long>(
                    0,
                    session_expires_at_unix_ - current_unix_seconds()
                )),
                std::to_string(session_expires_at_unix_),
                std::move(membership_info),
            };
        }
        try {
            start_presence_heartbeat(hardware);
        } catch (...) {
            const auto startup_error = std::current_exception();
            try {
                logout(hardware);
            } catch (...) {
                std::lock_guard<std::recursive_mutex> lock(session_mutex_);
                clear_session_secrets();
            }
            std::rethrow_exception(startup_error);
        }
        return result;
    }

public:
    LoaderStatus check_loader_status() const {
        reject_artifact_sink_reentry();
        const auto response = post_json("/v2/loader/status", nlohmann::json::object(), "");
        if (!has_exact_fields(response.body, {
                "success",
                "status",
                "title",
                "message",
                "revision",
                "updated_at",
                "manifest",
            })) {
            throw GatewayError(
                0,
                "Loader status response schema is invalid",
                "loader_manifest_signature_invalid"
            );
        }
        LoaderStatus status{
            json_bool(response.body, "success"),
            json_string(response.body, "status"),
            json_string(response.body, "title"),
            json_string(response.body, "message"),
            json_string(response.body, "revision"),
            json_string(response.body, "updated_at"),
            json_string(response.body, "manifest"),
        };
        verify_loader_status_signature(status);
        return status;
    }

    SessionStatus check_session(const HardwareIds& hardware) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        const auto response = post_json("/v2/auth/session", device_body(hardware), session_);
        const auto membership = json_object(response.body, "membership");
        if (!has_exact_fields(response.body, {
                "success",
                "user_id",
                "expires_at",
                "membership",
            }) ||
            !has_supported_membership_fields(membership) ||
            !json_bool(response.body, "success") ||
            !is_bounded_display_text(
                json_string(response.body, "user_id"),
                1,
                128,
                false
            ) ||
            !is_canonical_utc_timestamp(
                json_string(response.body, "expires_at")
            ) ||
            !valid_membership_payload(membership)) {
            throw GatewayError(
                0,
                "Session response schema is invalid",
                "session_response_invalid",
                "",
                "",
                response.request_id
            );
        }
        return SessionStatus{
            json_bool(response.body, "success"),
            json_string(response.body, "user_id"),
            json_string(response.body, "expires_at"),
            MembershipInfo{
                json_bool(membership, "is_active"),
                json_bool(membership, "is_lifetime"),
                json_string(membership, "active_until"),
                membership_remaining_seconds(membership),
            },
        };
    }

    ClientContext fetch_context(const HardwareIds& hardware) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        const auto response = post_json(
            "/v2/protected/context",
            device_body(hardware),
            session_
        );
        const auto application = json_object(
            response.body,
            "application"
        );
        const auto user = json_object(response.body, "user");
        const auto membership = json_object(user, "membership");
        const auto variables = application.find("variables");
        const auto files = application.find("files");
        if (!has_exact_fields(response.body, {
                "success",
                "application",
                "user",
                "server_time",
            }) ||
            !has_exact_fields(application, {
                "id",
                "name",
                "variables",
                "files",
            }) ||
            !has_exact_fields(user, {
                "id",
                "username",
                "membership",
            }) ||
            !has_supported_membership_fields(membership) ||
            !json_bool(response.body, "success") ||
            json_string(application, "id") != config_.application_id ||
            !is_bounded_display_text(
                json_string(application, "id"), 1, 128, false
            ) ||
            !is_bounded_display_text(
                json_string(application, "name"), 1, 255, false
            ) ||
            !is_bounded_display_text(
                json_string(user, "id"), 1, 128, false
            ) ||
            !is_bounded_display_text(
                json_string(user, "username"), 1, 255, false
            ) ||
            !valid_membership_payload(membership) ||
            !is_canonical_utc_timestamp(
                json_string(response.body, "server_time")
            ) ||
            variables == application.end() ||
            !variables->is_array() ||
            variables->size() > 1024 ||
            files == application.end() ||
            !files->is_array() ||
            files->size() > 4096) {
            throw GatewayError(
                0,
                "Application context response schema is invalid",
                "context_response_invalid",
                "",
                "",
                response.request_id
            );
        }

        ClientContext context;
        context.success = true;
        context.application_id = json_string(application, "id");
        context.application_name = json_string(application, "name");
        context.user_id = json_string(user, "id");
        context.username = json_string(user, "username");
        context.membership = MembershipInfo{
            json_bool(membership, "is_active"),
            json_bool(membership, "is_lifetime"),
            json_string(membership, "active_until"),
            membership_remaining_seconds(membership),
        };
        context.server_time = json_string(response.body, "server_time");
        context.variables.reserve(variables->size());
        for (const auto& item : *variables) {
            const std::string name = json_string(item, "name");
            const std::string value = json_string(item, "value");
            if (!has_exact_fields(item, {"name", "value"}) ||
                !is_bounded_display_text(name, 1, 255, false) ||
                (!value.empty() && !is_bounded_display_text(
                    value, 1, 65'536, true
                ))) {
                throw GatewayError(
                    0,
                    "Application variable response schema is invalid",
                    "context_response_invalid",
                    "",
                    "",
                    response.request_id
                );
            }
            context.variables.push_back({name, value});
        }
        context.files.reserve(files->size());
        for (const auto& item : *files) {
            const std::string id = json_string(item, "id");
            const std::string name = json_string(item, "name");
            const std::string mime_type = json_string(item, "mime_type");
            const auto encrypted = item.find("is_encrypted");
            if (!has_exact_fields(item, {
                    "id", "name", "mime_type", "is_encrypted"
                }) ||
                !is_canonical_uuid(id) ||
                !is_bounded_display_text(name, 1, 255, false) ||
                !is_bounded_display_text(mime_type, 1, 255, false) ||
                encrypted == item.end() || !encrypted->is_boolean()) {
                throw GatewayError(
                    0,
                    "Application file response schema is invalid",
                    "context_response_invalid",
                    "",
                    "",
                    response.request_id
                );
            }
            context.files.push_back({
                id,
                name,
                mime_type,
                encrypted->get<bool>(),
            });
        }
        return context;
    }

    DownloadedFile download_file(
        const std::string& file_id,
        const HardwareIds& hardware
    ) {
        reject_artifact_sink_reentry();
        if (!is_canonical_uuid(file_id)) {
            throw std::invalid_argument(
                "file_id must be a canonical lowercase UUID"
            );
        }
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);

        nlohmann::json request = device_body(hardware);
        SecureJsonScope request_guard{request};
        request["file_id"] = file_id;
        auto response = post_json(
            "/v2/protected/files/download",
            request,
            session_,
            context_file_response_limit()
        );
        SecureJsonScope response_guard{response.body};
        if (!has_exact_fields(response.body, {
                "success",
                "file_id",
                "name",
                "mime_type",
                "size_bytes",
                "sha256",
                "data",
                "manifest",
            }) ||
            !json_bool(response.body, "success") ||
            json_string(response.body, "file_id") != file_id ||
            !is_bounded_display_text(
                json_string(response.body, "name"), 1, 255, false
            ) ||
            !is_bounded_display_text(
                json_string(response.body, "mime_type"), 1, 255, false
            ) ||
            !is_safe_hex(json_string(response.body, "sha256"), 64)) {
            throw GatewayError(
                0,
                "File download response schema is invalid",
                "context_file_response_invalid",
                "",
                "",
                response.request_id
            );
        }

        const long long size_value = json_int64(
            response.body,
            "size_bytes",
            -1
        );
        if (size_value < 1 ||
            static_cast<unsigned long long>(size_value) >
                static_cast<unsigned long long>(
                    config_.max_context_file_bytes
                )) {
            throw GatewayError(
                0,
                "File download exceeds the configured limit",
                "context_file_too_large",
                "",
                "",
                response.request_id
            );
        }

        std::string manifest = json_string(response.body, "manifest");
        SecureStringScope manifest_guard{manifest};
        auto manifest_payload = verify_compact_token(
            manifest,
            "context_file_manifest"
        );
        SecureJsonScope manifest_payload_guard{manifest_payload};
        const std::string name = json_string(response.body, "name");
        const std::string mime_type = json_string(
            response.body,
            "mime_type"
        );
        const std::string expected_sha256 = json_string(
            response.body,
            "sha256"
        );
        if (
            json_string(manifest_payload, "application_id") !=
                config_.application_id ||
            json_string(manifest_payload, "file_id") != file_id ||
            json_string(manifest_payload, "file_name") != name ||
            json_string(manifest_payload, "mime_type") != mime_type ||
            json_int64(manifest_payload, "file_size", -1) != size_value ||
            json_string(manifest_payload, "file_sha256") !=
                expected_sha256 ||
            json_string(manifest_payload, "session_binding") !=
                session_binding_ ||
            json_int64(manifest_payload, "expires_at", 0) <=
                current_unix_seconds()
        ) {
            throw GatewayError(
                0,
                "File manifest binding is invalid",
                "context_file_manifest_binding_invalid",
                "",
                "",
                response.request_id
            );
        }

        std::string encoded = json_string(response.body, "data");
        SecureStringScope encoded_guard{encoded};
        const size_t maximum_encoded =
            ((config_.max_context_file_bytes + 2) / 3) * 4;
        if (encoded.empty() || encoded.size() > maximum_encoded) {
            throw GatewayError(
                0,
                "File payload encoding exceeds the configured limit",
                "context_file_response_invalid",
                "",
                "",
                response.request_id
            );
        }
        auto bytes = base64url_decode(encoded);
        SecureBytesScope bytes_guard{bytes};
        if (bytes.size() != static_cast<size_t>(size_value) ||
            sha256_hex(bytes) != expected_sha256) {
            throw GatewayError(
                0,
                "Downloaded file failed SHA-256 verification",
                "context_file_hash_mismatch",
                "",
                "",
                response.request_id
            );
        }

        DownloadedFile result;
        result.success = true;
        result.metadata = DownloadedFileMetadata{
            file_id,
            name,
            mime_type,
            expected_sha256,
            static_cast<size_t>(size_value),
        };
        result.bytes = std::move(bytes);
        return result;
    }

    void download_file_to(
        const std::string& file_id,
        const HardwareIds& hardware,
        const ContextFileSink& sink
    ) {
        reject_artifact_sink_reentry();
        if (!sink) {
            throw std::invalid_argument(
                "context file sink must be callable"
            );
        }
        auto downloaded = download_file(file_id, hardware);
        ArtifactSinkScope sink_scope;
        sink(
            downloaded.metadata,
            downloaded.bytes.data(),
            downloaded.bytes.size()
        );
    }

    std::vector<UserVariable> list_user_variables(
        const HardwareIds& hardware
    ) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        const auto response = post_json(
            "/v2/protected/user-variables/list",
            device_body(hardware),
            session_
        );
        const auto variables = response.body.find("variables");
        if (!has_exact_fields(response.body, {"success", "variables"}) ||
            !json_bool(response.body, "success") ||
            variables == response.body.end() ||
            !variables->is_array() ||
            variables->size() > 1024) {
            throw GatewayError(
                0,
                "User-variable list response schema is invalid",
                "user_variable_response_invalid",
                "",
                "",
                response.request_id
            );
        }

        std::vector<UserVariable> result;
        result.reserve(variables->size());
        size_t aggregate_bytes = 0;
        for (const auto& item : *variables) {
            const auto variable = parse_user_variable(item);
            aggregate_bytes += variable.name.size() + variable.value.size();
            if (aggregate_bytes > 128 * 1024 ||
                std::any_of(
                    result.begin(),
                    result.end(),
                    [&variable](const UserVariable& existing) {
                        return existing.name == variable.name;
                    }
                )) {
                throw GatewayError(
                    0,
                    "User-variable list response is ambiguous or too large",
                    "user_variable_response_invalid",
                    "",
                    "",
                    response.request_id
                );
            }
            result.push_back(variable);
        }
        return result;
    }

    UserVariable get_user_variable(
        const std::string& name,
        const HardwareIds& hardware
    ) {
        if (!valid_user_variable_name(name)) {
            throw GatewayError(
                0,
                "User-variable name is invalid",
                "user_variable_invalid"
            );
        }
        const auto variables = list_user_variables(hardware);
        const auto match = std::find_if(
            variables.begin(),
            variables.end(),
            [&name](const UserVariable& variable) {
                return variable.name == name;
            }
        );
        if (match == variables.end()) {
            throw GatewayError(
                404,
                "User variable was not found",
                "user_variable_not_found"
            );
        }
        return *match;
    }

    UserVariable set_user_variable(
        const std::string& name,
        const std::string& value,
        const HardwareIds& hardware
    ) {
        if (!valid_user_variable_name(name) ||
            !valid_user_variable_value(value)) {
            throw GatewayError(
                0,
                "User-variable name or value is invalid",
                "user_variable_invalid"
            );
        }
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        auto body = device_body(hardware);
        body["name"] = name;
        body["value"] = value;
        const auto response = post_json(
            "/v2/protected/user-variables/set",
            body,
            session_
        );
        const auto variable = json_object(response.body, "variable");
        if (!has_exact_fields(response.body, {"success", "variable"}) ||
            !json_bool(response.body, "success")) {
            throw GatewayError(
                0,
                "User-variable update response schema is invalid",
                "user_variable_response_invalid",
                "",
                "",
                response.request_id
            );
        }
        auto result = parse_user_variable(variable);
        if (result.name != name || result.value != value) {
            throw GatewayError(
                0,
                "User-variable update response binding is invalid",
                "user_variable_response_invalid",
                "",
                "",
                response.request_id
            );
        }
        return result;
    }

    nlohmann::json protected_action(const HardwareIds& hardware) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        auto response = post_json(
            "/v2/protected/action",
            device_body(hardware),
            session_
        );
        if (!has_exact_fields(response.body, {
                "success",
                "artifact_ticket",
                "expires_in",
                "artifact_id",
                "artifact_sha256",
            }) ||
            !json_bool(response.body, "success") ||
            !is_base64url(
                json_string(response.body, "artifact_ticket"),
                32
            ) ||
            json_int64(response.body, "expires_in", -1) < 1 ||
            json_int64(response.body, "expires_in", -1) > 3600 ||
            !is_artifact_id(json_string(response.body, "artifact_id")) ||
            !is_safe_hex(
                json_string(response.body, "artifact_sha256"),
                64
            )) {
            throw GatewayError(
                0,
                "Protected-action response schema is invalid",
                "protected_response_invalid"
            );
        }
        return std::move(response.body);
    }

    ArtifactTicket request_artifact(const HardwareIds& hardware) {
        auto response = protected_action(hardware);
        SecureJsonScope response_guard{response};
        return ArtifactTicket{
            json_bool(response, "success"),
            json_string(response, "artifact_ticket"),
            static_cast<int>(json_int64(response, "expires_in", 0)),
            json_string(response, "artifact_id"),
            json_string(response, "artifact_sha256"),
        };
    }

    ArtifactAuthorization redeem_artifact_ticket(
        const std::string& ticket,
        const HardwareIds& hardware
    ) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        if (!is_base64url(ticket, 32)) {
            throw std::invalid_argument("artifact ticket must encode 32 bytes");
        }
        nlohmann::json request = device_body(hardware);
        SecureJsonScope request_guard{request};
        request["ticket"] = ticket;
        auto response = post_artifact_request_with_retry(
            "/v2/artifact/redeem",
            request,
            "Artifact redemption retry budget was exhausted"
        );
        SecureJsonScope response_guard{response.body};
        if (!has_exact_fields(response.body, {
                "success",
                "authorization_consumed",
                "artifact_id",
                "artifact_sha256",
                "artifact_size",
                "chunk_size",
                "download_token",
                "expires_in",
                "manifest",
            }) ||
            !json_bool(response.body, "success") ||
            !json_bool(response.body, "authorization_consumed") ||
            !is_artifact_id(json_string(response.body, "artifact_id")) ||
            !is_safe_hex(
                json_string(response.body, "artifact_sha256"),
                64
            ) ||
            json_int64(response.body, "expires_in", -1) < 1 ||
            json_int64(response.body, "expires_in", -1) > 3600) {
            throw GatewayError(
                0,
                "Artifact redemption response schema is invalid",
                "artifact_manifest_binding_invalid"
            );
        }
        std::string manifest = json_string(response.body, "manifest");
        SecureStringScope manifest_guard{manifest};
        auto manifest_payload = verify_compact_token(
            manifest,
            "artifact_manifest"
        );
        SecureJsonScope manifest_payload_guard{manifest_payload};
        std::string download_token = json_string(
            response.body,
            "download_token"
        );
        SecureStringScope download_token_guard{download_token};
        const long long artifact_size = json_int64(
            response.body,
            "artifact_size"
        );
        const long long chunk_size = json_int64(
            response.body,
            "chunk_size"
        );
        const std::string expected_download_hash = sha256_hex(
            download_token
        );
        if (json_string(manifest_payload, "application_id") != config_.application_id ||
            json_string(manifest_payload, "artifact_id") != json_string(response.body, "artifact_id") ||
            json_string(manifest_payload, "artifact_sha256") != json_string(response.body, "artifact_sha256") ||
            json_int64(manifest_payload, "artifact_size") != artifact_size ||
            json_int64(manifest_payload, "chunk_size") != chunk_size ||
            json_string(manifest_payload, "download_token_hash") != expected_download_hash ||
            json_string(manifest_payload, "session_binding") != session_binding_ ||
            !is_base64url(download_token, 32) ||
            artifact_size < 1 ||
            static_cast<unsigned long long>(artifact_size) >
                static_cast<unsigned long long>(config_.max_artifact_bytes) ||
            chunk_size < 1024 ||
            chunk_size > 128 * 1024 ||
            json_int64(manifest_payload, "expires_at") <= current_unix_seconds()) {
            throw GatewayError(
                0,
                "Artifact manifest binding is invalid",
                "artifact_manifest_binding_invalid"
            );
        }
        return {
            json_bool(response.body, "success"),
            json_bool(response.body, "authorization_consumed"),
            json_string(response.body, "artifact_id"),
            json_string(response.body, "artifact_sha256"),
            artifact_size,
            chunk_size,
            std::move(download_token),
            std::move(manifest),
        };
    }

    std::vector<unsigned char> download_artifact(
        const std::string& ticket,
        const HardwareIds& hardware
    ) {
        reject_artifact_sink_reentry();
        std::vector<unsigned char> artifact;
        try {
            download_artifact_chunks_to(
                ticket,
                hardware,
                [&artifact](const unsigned char* data, size_t size) {
                    if (
                        size >
                        std::numeric_limits<size_t>::max() -
                            artifact.size()
                    ) {
                        throw GatewayError(
                            0,
                            "Artifact size exceeded local address space",
                            "artifact_download_invalid"
                        );
                    }
                    artifact.insert(artifact.end(), data, data + size);
                }
            );
            return artifact;
        } catch (...) {
            sodium_memzero(artifact.data(), artifact.size());
            throw;
        }
    }

    std::vector<unsigned char> download_artifact(
        const ArtifactTicket& ticket,
        const HardwareIds& hardware
    ) {
        if (!ticket.success) {
            throw GatewayError(
                0,
                "Artifact ticket is not successful",
                "artifact_ticket_invalid"
            );
        }
        return download_artifact(ticket.ticket, hardware);
    }

    void download_artifact_to(
        const std::string& ticket,
        const HardwareIds& hardware,
        const ArtifactChunkSink& sink
    ) {
        reject_artifact_sink_reentry();
        if (!sink) {
            throw std::invalid_argument(
                "artifact chunk sink must be callable"
            );
        }
        auto artifact = download_artifact(ticket, hardware);
        SecureBytesScope artifact_guard{artifact};
        ArtifactSinkScope sink_scope;
        sink(artifact.data(), artifact.size());
    }

    void download_artifact_to(
        const ArtifactTicket& ticket,
        const HardwareIds& hardware,
        const ArtifactChunkSink& sink
    ) {
        if (!ticket.success) {
            throw GatewayError(
                0,
                "Artifact ticket is not successful",
                "artifact_ticket_invalid"
            );
        }
        download_artifact_to(ticket.ticket, hardware, sink);
    }

private:
    static bool is_retryable_login_failure(
        const GatewayError& error
    ) noexcept {
        const long status = error.status_code();
        return
            error.code() == "network_error" &&
            (
                status == 0 ||
                status == 502 ||
                status == 503 ||
                status == 504
            );
    }

    void download_artifact_chunks_to(
        const std::string& ticket,
        const HardwareIds& hardware,
        const ArtifactChunkSink& sink
    ) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        ArtifactAuthorization authorization =
            redeem_artifact_ticket(ticket, hardware);
        SecureStringScope download_token_guard{
            authorization.download_token
        };
        SecureStringScope manifest_guard{authorization.manifest};
        if (!authorization.success ||
            !authorization.authorization_consumed) {
            throw GatewayError(
                0,
                "Artifact authorization was not accepted",
                "artifact_download_invalid"
            );
        }

        crypto_hash_sha256_state digest_state{};
        std::array<unsigned char, crypto_hash_sha256_BYTES> digest{};
        long long received = 0;
        try {
            if (crypto_hash_sha256_init(&digest_state) != 0) {
                throw GatewayError(
                    0,
                    "Unable to initialize artifact verification",
                    "crypto_failed"
                );
            }
            for (
                long long offset = 0;
                offset < authorization.artifact_size;
                offset += authorization.chunk_size
            ) {
                nlohmann::json request = device_body(hardware);
                SecureJsonScope request_guard{request};
                request["download_token"] = authorization.download_token;
                request["offset"] = offset;
                auto response =
                    post_artifact_chunk_with_retry(request);
                SecureJsonScope response_guard{response.body};
                if (!has_exact_fields(response.body, {
                        "success",
                        "artifact_id",
                        "artifact_sha256",
                        "offset",
                        "length",
                        "final",
                        "chunk_sha256",
                        "data",
                    }) ||
                    !json_bool(response.body, "success")) {
                    throw GatewayError(
                        0,
                        "Artifact chunk response schema is invalid",
                        "artifact_chunk_invalid"
                    );
                }
                std::string encoded =
                    json_string(response.body, "data");
                SecureStringScope encoded_guard{encoded};
                if (!is_base64url(encoded)) {
                    throw GatewayError(
                        0,
                        "Artifact chunk encoding is invalid",
                        "artifact_chunk_invalid"
                    );
                }
                auto chunk = base64url_decode(encoded);
                SecureBytesScope chunk_guard{chunk};
                const long long expected_length = std::min<long long>(
                    authorization.chunk_size,
                    authorization.artifact_size - offset
                );
                const bool expected_final =
                    offset + expected_length ==
                        authorization.artifact_size;
                std::string chunk_string(
                    reinterpret_cast<const char*>(chunk.data()),
                    chunk.size()
                );
                SecureStringScope chunk_string_guard{chunk_string};
                const std::string chunk_hash = sha256_hex(chunk_string);
                if (json_string(response.body, "artifact_id") !=
                        authorization.artifact_id ||
                    json_string(response.body, "artifact_sha256") !=
                        authorization.artifact_sha256 ||
                    json_int64(response.body, "offset", -1) != offset ||
                    json_int64(response.body, "length", -1) !=
                        expected_length ||
                    json_bool(response.body, "final", !expected_final) !=
                        expected_final ||
                    json_string(response.body, "chunk_sha256") !=
                        chunk_hash ||
                    static_cast<long long>(chunk.size()) !=
                        expected_length ||
                    base64url_encode(chunk) != encoded) {
                    throw GatewayError(
                        0,
                        "Artifact chunk binding is invalid",
                        "artifact_chunk_invalid"
                    );
                }
                if (
                    crypto_hash_sha256_update(
                        &digest_state,
                        chunk.data(),
                        static_cast<unsigned long long>(chunk.size())
                    ) != 0
                ) {
                    throw GatewayError(
                        0,
                        "Unable to update artifact verification",
                        "crypto_failed"
                    );
                }
                {
                    ArtifactSinkScope sink_scope;
                    sink(chunk.data(), chunk.size());
                }
                received += static_cast<long long>(chunk.size());
            }

            if (
                crypto_hash_sha256_final(
                    &digest_state,
                    digest.data()
                ) != 0
            ) {
                throw GatewayError(
                    0,
                    "Unable to finalize artifact verification",
                    "crypto_failed"
                );
            }
            std::vector<unsigned char> digest_bytes(
                digest.begin(),
                digest.end()
            );
            SecureBytesScope digest_bytes_guard{digest_bytes};
            const std::string digest_hex = bytes_to_hex(digest_bytes);
            if (
                received != authorization.artifact_size ||
                digest_hex != authorization.artifact_sha256
            ) {
                throw GatewayError(
                    0,
                    "Downloaded artifact failed SHA-256 verification",
                    "artifact_hash_mismatch"
                );
            }
        } catch (...) {
            sodium_memzero(&digest_state, sizeof(digest_state));
            sodium_memzero(digest.data(), digest.size());
            throw;
        }
        sodium_memzero(&digest_state, sizeof(digest_state));
        sodium_memzero(digest.data(), digest.size());
    }

public:
    LoginResult rotate_session(const HardwareIds& hardware) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        validate_hardware_ids(hardware);
        require_session();
        validate_device_key_anchor(hardware, device_key_id_);

        std::array<unsigned char, crypto_kx_PUBLICKEYBYTES> client_public{};
        std::array<unsigned char, crypto_kx_SECRETKEYBYTES> client_secret{};
        SecureBytesScope client_secret_guard{client_secret};
        if (crypto_kx_keypair(client_public.data(), client_secret.data()) != 0) {
            throw GatewayError(0, "Unable to generate the rotation key", "crypto_failed");
        }
        const std::string client_public_encoded = base64url_encode(
            std::vector<unsigned char>(client_public.begin(), client_public.end())
        );
        const std::string client_nonce = random_nonce();
        nlohmann::json body = device_body(hardware);
        body["device_snapshot_digest"] = hardware.device_snapshot_digest;
        body["components"] = components_json(hardware);
        body["client_nonce"] = client_nonce;
        body["client_public_key"] = client_public_encoded;
        SecureJsonScope body_guard{body};

        auto response = post_session_rotation_with_retry(body);
        SecureJsonScope response_guard{response.body};
        if (!has_exact_fields(response.body, {
                "success",
                "grant",
            }) ||
            !json_bool(response.body, "success") ||
            json_string(response.body, "grant").empty()) {
            throw GatewayError(
                0,
                "Session rotation response schema is invalid",
                "session_rotation_response_invalid"
            );
        }
        auto grant = verify_compact_token(
            json_string(response.body, "grant"),
            "login_grant"
        );
        SecureJsonScope grant_guard{grant};
        establish_session_from_grant(
            grant,
            hardware,
            client_nonce,
            client_public_encoded,
            client_secret,
            device_key_id_,
            "rotation"
        );
        return LoginResult{
            true,
            static_cast<int>(std::max<long long>(
                0,
                session_expires_at_unix_ - current_unix_seconds()
            )),
            std::to_string(session_expires_at_unix_),
        };
    }

    PresenceStatus heartbeat(const HardwareIds& hardware) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        auto body = device_body(hardware);
        body["maintenance_restart_capability"] =
            config_.enable_user_confirmed_maintenance_restart;
        const auto response = post_json(
            "/v2/presence/heartbeat",
            body,
            session_
        );
        if (!has_exact_fields(response.body, {
                "success",
                "presence_status",
                "server_time",
                "next_heartbeat_seconds",
                "maintenance_restart",
            }) ||
            !json_bool(response.body, "success") ||
            json_string(response.body, "presence_status") != "online" ||
            !is_canonical_utc_timestamp(
                json_string(response.body, "server_time")
            ) ||
            json_int64(response.body, "next_heartbeat_seconds", -1) < 10 ||
            json_int64(response.body, "next_heartbeat_seconds", -1) > 60) {
            throw GatewayError(
                0,
                "Presence response schema is invalid",
                "presence_response_invalid"
            );
        }
        auto command = parse_maintenance_restart(
            response.body["maintenance_restart"],
            hardware
        );
        if (command.available) {
            store_pending_maintenance_restart(command);
        }
        return PresenceStatus{
            json_bool(response.body, "success"),
            json_string(response.body, "presence_status"),
            json_string(response.body, "server_time"),
            static_cast<long>(json_int64(
                response.body,
                "next_heartbeat_seconds",
                config_.presence_heartbeat_seconds
            )),
            std::move(command),
        };
    }

    MaintenanceRestartCommand pending_maintenance_restart() const {
        std::lock_guard<std::mutex> lock(maintenance_restart_mutex_);
        return pending_maintenance_restart_;
    }

    MaintenanceRestartResolution resolve_maintenance_restart(
        const MaintenanceRestartCommand& command,
        bool user_approved,
        const HardwareIds& hardware
    ) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lifecycle_lock(
            client_lifecycle_mutex_
        );
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        validate_pending_maintenance_restart(command);
        if (
            command.command_expires_at <= current_unix_seconds()
        ) {
            clear_pending_maintenance_restart(command.command_id);
            throw GatewayError(
                0,
                "Maintenance restart command expired",
                "maintenance_restart_expired"
            );
        }

        auto decision_body = device_body(hardware);
        decision_body["command_id"] = command.command_id;
        decision_body["decision"] =
            user_approved ? "accepted" : "declined";
        const auto decision_response = post_json(
            "/v2/maintenance/restart/decision",
            decision_body,
            session_
        );
        const std::string expected_decision =
            user_approved ? "accepted" : "declined";
        if (
            !has_exact_fields(decision_response.body, {
                "success",
                "command_id",
                "state",
            }) ||
            !json_bool(decision_response.body, "success") ||
            json_string(decision_response.body, "command_id") !=
                command.command_id ||
            json_string(decision_response.body, "state") !=
                expected_decision
        ) {
            throw GatewayError(
                0,
                "Maintenance restart decision response is invalid",
                "maintenance_restart_response_invalid"
            );
        }

        if (!user_approved) {
            clear_pending_maintenance_restart(command.command_id);
            return MaintenanceRestartResolution{
                true,
                false,
                false,
                "declined",
            };
        }

        const bool scheduled =
            schedule_non_forced_windows_restart(command);
        auto result_body = device_body(hardware);
        result_body["command_id"] = command.command_id;
        result_body["result"] = scheduled ? "scheduled" : "failed";
        try {
            const auto result_response = post_json(
                "/v2/maintenance/restart/result",
                result_body,
                session_
            );
            const std::string expected_result =
                scheduled ? "scheduled" : "failed";
            if (
                !has_exact_fields(result_response.body, {
                    "success",
                    "command_id",
                    "state",
                }) ||
                !json_bool(result_response.body, "success") ||
                json_string(result_response.body, "command_id") !=
                    command.command_id ||
                json_string(result_response.body, "state") !=
                    expected_result
            ) {
                throw GatewayError(
                    0,
                    "Maintenance restart result response is invalid",
                    "maintenance_restart_response_invalid"
                );
            }
        } catch (...) {
            clear_pending_maintenance_restart(command.command_id);
            throw;
        }
        clear_pending_maintenance_restart(command.command_id);
        return MaintenanceRestartResolution{
            true,
            true,
            scheduled,
            scheduled ? "scheduled" : "failed",
        };
    }

    MaintenanceRestartResolution prompt_and_resolve_maintenance_restart(
        const MaintenanceRestartCommand& command,
        const HardwareIds& hardware
    ) {
        if (!config_.enable_user_confirmed_maintenance_restart) {
            throw GatewayError(
                0,
                "User-confirmed maintenance restart support is disabled",
                "maintenance_restart_disabled"
            );
        }
#ifdef _WIN32
        const std::wstring title = utf8_to_wide(command.title);
        const std::wstring message = utf8_to_wide(
            command.message +
            "\n\nRageAuth has requested a Windows maintenance restart. "
            "Open applications will not be forced closed. If you approve, "
            "Windows will begin a " +
            std::to_string(command.countdown_seconds) +
            "-second restart countdown.\n\nRestart this computer?"
        );
        const int response = MessageBoxW(
            nullptr,
            message.c_str(),
            title.c_str(),
            MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2 | MB_TASKMODAL
        );
        return resolve_maintenance_restart(
            command,
            response == IDYES,
            hardware
        );
#else
        (void)command;
        (void)hardware;
        throw GatewayError(
            0,
            "Maintenance restart support requires Windows",
            "maintenance_restart_unsupported"
        );
#endif
    }

    void logout(const HardwareIds& hardware) {
        reject_artifact_sink_reentry();
        std::lock_guard<std::recursive_mutex> lifecycle_lock(
            client_lifecycle_mutex_
        );
        stop_presence_heartbeat();
        clear_all_pending_maintenance_restarts();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        if (session_.empty()) {
            return;
        }
        try {
            const auto response = post_json(
                "/v2/auth/logout",
                device_body(hardware),
                session_
            );
            if (!has_exact_fields(response.body, {"success"}) ||
                !json_bool(response.body, "success")) {
                throw GatewayError(
                    0,
                    "Logout response schema is invalid",
                    "logout_response_invalid"
                );
            }
        } catch (...) {
            clear_session_secrets();
            throw;
        }
        clear_session_secrets();
    }

    void logout() = delete;

    bool has_session() const {
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        return !session_.empty();
    }

private:
    struct HttpResponse {
        long status = 0;
        nlohmann::json body;
        std::string request_id;

        HttpResponse() = default;

        HttpResponse(
            long status_value,
            nlohmann::json body_value,
            std::string request_id_value
        )
            : status(status_value),
              body(std::move(body_value)),
              request_id(std::move(request_id_value)) {}

        HttpResponse(const HttpResponse&) = delete;
        HttpResponse& operator=(const HttpResponse&) = delete;

        HttpResponse(HttpResponse&& other) noexcept
            : status(other.status),
              body(std::move(other.body)),
              request_id(std::move(other.request_id)) {
            other.status = 0;
        }

        HttpResponse& operator=(HttpResponse&& other) noexcept {
            if (this != &other) {
                Client::secure_clear_json(body);
                status = other.status;
                body = std::move(other.body);
                request_id = std::move(other.request_id);
                other.status = 0;
            }
            return *this;
        }

        ~HttpResponse() {
            Client::secure_clear_json(body);
        }
    };

    struct ResponseBuffer {
        std::string body;
        size_t max_bytes = 0;
        bool exceeded = false;
        std::string request_id;
    };

    struct CurlHandleDeleter {
        void operator()(CURL* handle) const noexcept {
            if (handle != nullptr) {
                curl_easy_cleanup(handle);
            }
        }
    };

    struct SecureHeaderScope {
        curl_slist*& headers;

        ~SecureHeaderScope() noexcept {
            Client::secure_free_headers(headers);
        }
    };

    nlohmann::json components_json(const HardwareIds& hardware) const {
        nlohmann::json output = nlohmann::json::array();
        for (const auto& component : hardware.components) {
            output.push_back({
                {"kind", component.kind},
                {"digest", component.digest},
                {"stability", component.stability},
            });
        }
        return output;
    }

    static nlohmann::json device_identity_json(
        const rageauth_device_key::PublicIdentity& identity
    ) {
        return {
            {"algorithm", identity.algorithm},
            {"key_id", identity.key_id},
            {"x", identity.x},
            {"y", identity.y},
            {"storage", identity.storage},
        };
    }

    static nlohmann::json hardware_inventory_json(
        const rageauth_hardware_inventory::Inventory& inventory
    ) {
        nlohmann::json items = nlohmann::json::array();
        for (const auto& item : inventory.items) {
            items.push_back({
                {"category", item.category},
                {"instance", item.instance},
                {"name", item.name},
                {"value", item.value},
                {"identifier", item.identifier},
                {"source", item.source},
            });
        }
        return {
            {"schema_version", inventory.schema_version},
            {"consent_version", inventory.consent_version},
            {"items", std::move(items)},
        };
    }

    static void validate_hardware_inventory(
        const rageauth_hardware_inventory::Inventory& inventory
    ) {
        static const std::array<const char*, 14> categories = {
            "application",
            "baseboard",
            "bios",
            "chassis",
            "display",
            "gpu",
            "memory",
            "network",
            "operating_system",
            "processor",
            "security",
            "storage",
            "system",
            "time_sync",
        };
        static const std::array<const char*, 14> sources = {
            "code_integrity_api",
            "device_guard",
            "display_api",
            "ip_helper",
            "registry",
            "security_api",
            "service_control",
            "setupapi",
            "smbios",
            "storage_api",
            "system_api",
            "tbs",
            "uninstall_registry",
            "vendor_api",
        };
        if (
            inventory.schema_version != 1 ||
            !is_inventory_token(
                inventory.consent_version,
                3,
                64
            ) ||
            inventory.items.empty() ||
            inventory.items.size() >
                rageauth_hardware_inventory::
                    MAX_EXTENDED_INVENTORY_ITEMS
        ) {
            throw GatewayError(
                0,
                "Hardware inventory provider returned an invalid record",
                "hardware_inventory_invalid"
            );
        }
        std::string previous;
        size_t value_bytes = 0;
        for (const auto& item : inventory.items) {
            const bool known_category =
                std::find(
                    categories.begin(),
                    categories.end(),
                    item.category
                ) != categories.end();
            const bool known_source =
                std::find(
                    sources.begin(),
                    sources.end(),
                    item.source
                ) != sources.end();
            const std::string identity =
                item.category + '\0' + item.instance + '\0' + item.name;
            value_bytes += item.value.size();
            if (
                !known_category ||
                !known_source ||
                !is_inventory_token(item.instance, 1, 64) ||
                !is_inventory_name(item.name) ||
                !is_bounded_display_text(
                    item.value,
                    1,
                    512,
                    false
                ) ||
                (!previous.empty() && identity <= previous) ||
                value_bytes >
                    rageauth_hardware_inventory::
                        MAX_EXTENDED_INVENTORY_VALUE_BYTES
            ) {
                throw GatewayError(
                    0,
                    "Hardware inventory provider returned an invalid record",
                    "hardware_inventory_invalid"
                );
            }
            previous = identity;
        }
    }

    static bool is_inventory_token(
        const std::string& value,
        size_t minimum,
        size_t maximum
    ) {
        return value.size() >= minimum &&
            value.size() <= maximum &&
            is_ascii_alphanumeric(value.front()) &&
            std::all_of(
                value.begin(),
                value.end(),
                [](unsigned char ch) {
                    return is_ascii_alphanumeric(
                        static_cast<char>(ch)
                    ) ||
                        ch == '.' ||
                        ch == '_' ||
                        ch == '-';
                }
            );
    }

    static bool is_inventory_name(const std::string& value) {
        return value.size() >= 1 &&
            value.size() <= 48 &&
            is_ascii_alphanumeric(value.front()) &&
            std::all_of(
                value.begin(),
                value.end(),
                [](unsigned char ch) {
                    return (ch >= 'a' && ch <= 'z') ||
                        (ch >= '0' && ch <= '9') ||
                        ch == '_';
                }
            );
    }

    static bool is_ascii_alphanumeric(char value) {
        return (
            (value >= '0' && value <= '9') ||
            (value >= 'A' && value <= 'Z') ||
            (value >= 'a' && value <= 'z')
        );
    }

    static void validate_device_attestation_evidence(
        const DeviceAttestationEvidence& evidence
    ) {
        if (
            (evidence.format != "windows-tpm-key-attestation-v1" &&
             evidence.format != "windows-vbs-key-attestation-v1") ||
            evidence.statement.size() < 64 ||
            evidence.statement.size() > 24 * 1024 ||
            !is_base64url(evidence.statement) ||
            evidence.certificate_chain.size() > 3
        ) {
            throw GatewayError(
                0,
                "Device attestation provider returned invalid evidence",
                "device_attestation_invalid"
            );
        }
        for (const auto& certificate : evidence.certificate_chain) {
            if (
                certificate.size() < 64 ||
                certificate.size() > 8 * 1024 ||
                !is_base64url(certificate)
            ) {
                throw GatewayError(
                    0,
                    "Device attestation provider returned an invalid certificate chain",
                    "device_attestation_invalid"
                );
            }
        }
    }

    std::string components_digest(const HardwareIds& hardware) const {
        std::string canonical;
        SecureStringScope canonical_guard{canonical};
        for (size_t index = 0; index < hardware.components.size(); ++index) {
            const auto& component = hardware.components[index];
            if (index != 0) {
                canonical += "\n--\n";
            }
            canonical += component.kind;
            canonical += "\n";
            canonical += component.digest;
            canonical += "\n";
            canonical += std::to_string(component.stability);
        }
        return sha256_hex(canonical);
    }

    void verify_login_challenge(
        const nlohmann::json& challenge,
        const std::string& client_nonce,
        const std::string& client_public_key,
        const std::string& device_key_id
    ) const {
        const std::string challenge_id = json_string(
            challenge,
            "challenge_id"
        );
        if (!is_safe_identifier(challenge_id, 32, 32) ||
            json_string(challenge, "application_id") != config_.application_id ||
            json_string(challenge, "client_nonce") != client_nonce ||
            json_string(challenge, "client_public_key") != client_public_key ||
            !is_base64url_32(
                json_string(challenge, "preauth_server_public_key")
            ) ||
            json_string(challenge, "device_key_id") != device_key_id ||
            json_string(challenge, "loader_version") != config_.loader_version) {
            throw GatewayError(
                0,
                "Signed login challenge binding is invalid",
                "login_challenge_binding_invalid"
            );
        }
    }

    nlohmann::json verify_compact_token(
        std::string token,
        const std::string& expected_type
    ) const {
        SecureStringScope token_guard{token};
        if (token.empty() || token.size() > 16 * 1024) {
            throw GatewayError(0, "Signed server token is missing or oversized", "server_signature_invalid");
        }
        auto parts = split_compact_token(token);
        SecureStringArrayScope parts_guard{parts};
        const std::string trusted_public_key =
            signing_public_key_for(parts[1]);
        if (parts[0] != "rageauth-v2" ||
            trusted_public_key.empty() ||
            !is_base64url(parts[2]) ||
            !is_base64url(parts[3])) {
            throw GatewayError(0, "Signed server token header is invalid", "server_signature_invalid");
        }

        auto public_key = base64url_decode(trusted_public_key);
        SecureBytesScope public_key_guard{public_key};
        auto signature = base64url_decode(parts[3]);
        SecureBytesScope signature_guard{signature};
        std::string signing_input =
            "rageauth-v2\n" + parts[1] + "\n" + parts[2];
        SecureStringScope signing_input_guard{signing_input};
        if (public_key.size() != crypto_sign_PUBLICKEYBYTES ||
            signature.size() != crypto_sign_BYTES ||
            crypto_sign_verify_detached(
                signature.data(),
                reinterpret_cast<const unsigned char*>(signing_input.data()),
                static_cast<unsigned long long>(signing_input.size()),
                public_key.data()
            ) != 0) {
            throw GatewayError(0, "Server signature verification failed", "server_signature_invalid");
        }

        auto payload_bytes = base64url_decode(parts[2]);
        SecureBytesScope payload_bytes_guard{payload_bytes};
        std::string payload_text(payload_bytes.begin(), payload_bytes.end());
        SecureStringScope payload_text_guard{payload_text};
        nlohmann::json payload;
        try {
            payload = nlohmann::json::parse(payload_text);
        } catch (...) {
            throw GatewayError(0, "Signed server payload is invalid", "server_payload_invalid");
        }
        try {
            if (!payload.is_object() ||
                json_int64(payload, "version") != 2 ||
                json_string(payload, "type") != expected_type ||
                json_string(payload, "key_id") != parts[1]) {
                throw GatewayError(0, "Signed server payload type is invalid", "server_payload_invalid");
            }

            const long long issued_at = json_int64(payload, "issued_at");
            const long long expires_at = json_int64(payload, "expires_at");
            const long long now = current_unix_seconds();
            const long long maximum_lifetime =
                compact_token_maximum_lifetime(expected_type);
            if (!has_exact_compact_token_schema(payload, expected_type)) {
                throw GatewayError(
                    0,
                    "Signed server payload schema is invalid",
                    "server_payload_invalid"
                );
            }
            if (issued_at <= 0 ||
                issued_at > now + config_.server_clock_skew_seconds ||
                expires_at <= now ||
                expires_at < issued_at ||
                expires_at - issued_at >
                    maximum_lifetime + config_.server_clock_skew_seconds) {
                throw GatewayError(0, "Signed server payload is stale", "server_payload_stale");
            }
        } catch (...) {
            secure_clear_json(payload);
            throw;
        }
        return payload;
    }

    static bool has_exact_compact_token_schema(
        const nlohmann::json& payload,
        const std::string& expected_type
    ) {
        if (expected_type == "login_challenge") {
            return has_exact_fields(payload, {
                "version",
                "type",
                "key_id",
                "challenge_id",
                "application_id",
                "client_nonce",
                "client_public_key",
                "preauth_server_public_key",
                "device_key_id",
                "loader_version",
                "issued_at",
                "expires_at",
            });
        }
        if (expected_type == "login_grant") {
            return has_exact_fields(payload, {
                "version",
                "type",
                "key_id",
                "application_id",
                "session",
                "session_binding",
                "client_nonce",
                "client_public_key",
                "server_public_key",
                "hardware_id",
                "gpu_hardware_id",
                "device_snapshot_digest",
                "device_key_id",
                "challenge_id",
                "loader_version",
                "issued_at",
                "expires_at",
            });
        }
        if (expected_type == "artifact_manifest") {
            return has_exact_fields(payload, {
                "version",
                "type",
                "key_id",
                "application_id",
                "artifact_id",
                "artifact_sha256",
                "artifact_size",
                "chunk_size",
                "download_token_hash",
                "session_binding",
                "issued_at",
                "expires_at",
            });
        }
        if (expected_type == "context_file_manifest") {
            return has_exact_fields(payload, {
                "version",
                "type",
                "key_id",
                "application_id",
                "file_id",
                "file_name",
                "mime_type",
                "file_size",
                "file_sha256",
                "session_binding",
                "issued_at",
                "expires_at",
            });
        }
        if (expected_type == "loader_status") {
            return has_exact_fields(payload, {
                "version",
                "type",
                "key_id",
                "application_id",
                "status",
                "title",
                "message",
                "revision",
                "updated_at",
                "issued_at",
                "expires_at",
            });
        }
        if (expected_type == "maintenance_restart") {
            return has_exact_fields(payload, {
                "version",
                "type",
                "key_id",
                "application_id",
                "command_id",
                "user_id",
                "session_binding",
                "device_key_id",
                "hardware_id",
                "gpu_hardware_id",
                "loader_version",
                "action",
                "requires_user_confirmation",
                "force_apps_closed",
                "title",
                "message",
                "countdown_seconds",
                "command_expires_at",
                "issued_at",
                "expires_at",
            });
        }
        if (expected_type == "error_response") {
            return has_exact_fields(payload, {
                "version",
                "type",
                "key_id",
                "application_id",
                "method",
                "path",
                "status_code",
                "request_body_sha256",
                "request_nonce",
                "code",
                "error",
                "title",
                "message",
                "issued_at",
                "expires_at",
            });
        }
        return false;
    }

    static bool has_exact_fields(
        const nlohmann::json& value,
        std::initializer_list<const char*> fields
    ) {
        if (!value.is_object() || value.size() != fields.size()) {
            return false;
        }
        return std::all_of(
            fields.begin(),
            fields.end(),
            [&value](const char* field) {
                return value.contains(field);
            }
        );
    }

    static long long compact_token_maximum_lifetime(
        const std::string& expected_type
    ) {
        if (expected_type == "error_response") {
            return 60;
        }
        if (
            expected_type == "login_challenge" ||
            expected_type == "loader_status" ||
            expected_type == "maintenance_restart" ||
            expected_type == "context_file_manifest"
        ) {
            return 300;
        }
        if (
            expected_type == "login_grant" ||
            expected_type == "artifact_manifest"
        ) {
            return 3600;
        }
        throw GatewayError(
            0,
            "Signed server payload type is unsupported",
            "server_payload_invalid"
        );
    }

    std::string signing_public_key_for(const std::string& key_id) const {
        if (key_id == config_.server_signing_key_id) {
            return config_.server_signing_public_key;
        }
        if (
            !config_.secondary_server_signing_key_id.empty() &&
            key_id == config_.secondary_server_signing_key_id
        ) {
            return config_.secondary_server_signing_public_key;
        }
        return "";
    }

    void establish_session_from_grant(
        const nlohmann::json& grant,
        const HardwareIds& hardware,
        const std::string& client_nonce,
        const std::string& client_public_key,
        const std::array<unsigned char, crypto_kx_SECRETKEYBYTES>& client_secret,
        const std::string& expected_device_key_id,
        const std::string& expected_challenge_id
    ) {
        if (json_string(grant, "application_id") != config_.application_id ||
            json_string(grant, "client_nonce") != client_nonce ||
            json_string(grant, "client_public_key") != client_public_key ||
            json_string(grant, "hardware_id") != hardware.hardware_id ||
            json_string(grant, "gpu_hardware_id") != hardware.gpu_hardware_id ||
            json_string(grant, "device_snapshot_digest") != hardware.device_snapshot_digest ||
            json_string(grant, "device_key_id") != expected_device_key_id ||
            json_string(grant, "challenge_id") != expected_challenge_id ||
            json_string(grant, "loader_version") != config_.loader_version) {
            throw GatewayError(0, "Signed login grant binding is invalid", "login_grant_binding_invalid");
        }

        std::string replacement_session = json_string(grant, "session");
        SecureStringScope replacement_session_guard{replacement_session};
        const std::string server_public_encoded = json_string(
            grant,
            "server_public_key"
        );
        std::string expected_session_binding = sha256_hex(
            "rageauth-v2/session-binding/v1\n" + replacement_session
        );
        SecureStringScope expected_session_binding_guard{
            expected_session_binding
        };
        if (!is_base64url(replacement_session, 48) ||
            !is_base64url(
                server_public_encoded,
                crypto_scalarmult_curve25519_BYTES
            ) ||
            json_string(grant, "session_binding") != expected_session_binding) {
            throw GatewayError(0, "Signed login grant is incomplete", "invalid_gateway_session");
        }
        auto server_public = base64url_decode(server_public_encoded);
        SecureBytesScope server_public_guard{server_public};
        if (server_public.size() != crypto_scalarmult_curve25519_BYTES) {
            throw GatewayError(0, "Signed server key is invalid", "invalid_gateway_session");
        }

        std::array<unsigned char, crypto_scalarmult_curve25519_BYTES> shared{};
        SecureBytesScope shared_guard{shared};
        if (crypto_scalarmult_curve25519(
                shared.data(),
                client_secret.data(),
                server_public.data()
            ) != 0) {
            throw GatewayError(0, "Unable to derive the session proof", "crypto_failed");
        }
        std::string replacement_proof_key = derive_v2_proof_key(
            shared,
            client_nonce,
            hardware.device_snapshot_digest
        );
        SecureStringScope replacement_proof_key_guard{replacement_proof_key};

        const long long expires_at = json_int64(grant, "expires_at");
        if (expires_at <= current_unix_seconds()) {
            throw GatewayError(0, "Signed login grant has expired", "server_payload_stale");
        }
        session_.swap(replacement_session);
        proof_key_.swap(replacement_proof_key);
        session_binding_.swap(expected_session_binding);
        device_key_id_ = expected_device_key_id;
        session_expires_at_unix_ = expires_at;
    }

    std::string derive_v2_proof_key(
        const std::array<unsigned char, crypto_scalarmult_curve25519_BYTES>& shared,
        const std::string& client_nonce,
        const std::string& device_snapshot_digest
    ) const {
        std::string salt_material =
            "rageauth-v2\n" +
            config_.application_id + "\n" +
            client_nonce + "\n" +
            device_snapshot_digest;
        SecureStringScope salt_material_guard{salt_material};
        auto salt = bcrypt_hash(
            BCRYPT_SHA256_ALGORITHM,
            salt_material,
            nullptr
        );
        SecureBytesScope salt_guard{salt};
        std::array<unsigned char, crypto_auth_hmacsha256_BYTES> prk{};
        std::array<unsigned char, crypto_auth_hmacsha256_BYTES> first{};
        std::array<unsigned char, crypto_auth_hmacsha256_BYTES> second{};
        crypto_auth_hmacsha256_state state{};
        if (crypto_auth_hmacsha256_init(
                &state,
                salt.data(),
                salt.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                shared.data(),
                shared.size()
            ) != 0 ||
            crypto_auth_hmacsha256_final(&state, prk.data()) != 0) {
            sodium_memzero(&state, sizeof(state));
            sodium_memzero(prk.data(), prk.size());
            throw GatewayError(0, "Unable to derive the session proof", "crypto_failed");
        }
        const std::string info = "rageauth-v2/session-proof/v1";
        const unsigned char first_counter = 1;
        if (
            crypto_auth_hmacsha256_init(
                &state,
                prk.data(),
                prk.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                reinterpret_cast<const unsigned char*>(info.data()),
                info.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                &first_counter,
                1
            ) != 0 ||
            crypto_auth_hmacsha256_final(&state, first.data()) != 0
        ) {
            sodium_memzero(&state, sizeof(state));
            sodium_memzero(prk.data(), prk.size());
            sodium_memzero(first.data(), first.size());
            sodium_memzero(second.data(), second.size());
            throw GatewayError(
                0,
                "Unable to derive the session proof",
                "crypto_failed"
            );
        }

        const unsigned char second_counter = 2;
        if (
            crypto_auth_hmacsha256_init(
                &state,
                prk.data(),
                prk.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                first.data(),
                first.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                reinterpret_cast<const unsigned char*>(info.data()),
                info.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                &second_counter,
                1
            ) != 0 ||
            crypto_auth_hmacsha256_final(&state, second.data()) != 0
        ) {
            sodium_memzero(&state, sizeof(state));
            sodium_memzero(prk.data(), prk.size());
            sodium_memzero(first.data(), first.size());
            sodium_memzero(second.data(), second.size());
            throw GatewayError(
                0,
                "Unable to derive the session proof",
                "crypto_failed"
            );
        }

        std::vector<unsigned char> output;
        output.reserve(48);
        output.insert(output.end(), first.begin(), first.end());
        output.insert(output.end(), second.begin(), second.begin() + 16);
        sodium_memzero(&state, sizeof(state));
        sodium_memzero(prk.data(), prk.size());
        sodium_memzero(first.data(), first.size());
        sodium_memzero(second.data(), second.size());
        const std::string encoded = base64url_encode(output);
        sodium_memzero(output.data(), output.size());
        return encoded;
    }

    std::vector<unsigned char> derive_pre_auth_key(
        const std::array<unsigned char, crypto_kx_SECRETKEYBYTES>& client_secret,
        const std::string& client_nonce,
        const std::string& client_public_key,
        const std::string& server_public_key,
        const std::string& challenge_id,
        const std::string& device_key_id
    ) const {
        if (!is_base64url_32(server_public_key) ||
            !is_safe_identifier(challenge_id, 32, 32) ||
            !is_safe_hex(device_key_id, 64)) {
            throw GatewayError(
                0,
                "Signed pre-authentication key material is invalid",
                "login_challenge_binding_invalid"
            );
        }
        auto server_public = base64url_decode(server_public_key);
        SecureBytesScope server_public_guard{server_public};
        if (server_public.size() != crypto_scalarmult_curve25519_BYTES) {
            throw GatewayError(
                0,
                "Signed pre-authentication server key is invalid",
                "login_challenge_binding_invalid"
            );
        }

        std::array<unsigned char, crypto_scalarmult_curve25519_BYTES> shared{};
        SecureBytesScope shared_guard{shared};
        if (crypto_scalarmult_curve25519(
                shared.data(),
                client_secret.data(),
                server_public.data()
            ) != 0) {
            throw GatewayError(
                0,
                "Unable to derive the pre-authentication key",
                "crypto_failed"
            );
        }

        std::string salt_material =
            "rageauth-v2/preauth-salt/v1\n" +
            config_.application_id + "\n" +
            challenge_id + "\n" +
            client_nonce + "\n" +
            client_public_key + "\n" +
            server_public_key + "\n" +
            device_key_id + "\n" +
            config_.loader_version;
        SecureStringScope salt_material_guard{salt_material};
        auto salt = bcrypt_hash(
            BCRYPT_SHA256_ALGORITHM,
            salt_material,
            nullptr
        );
        SecureBytesScope salt_guard{salt};

        std::array<unsigned char, crypto_auth_hmacsha256_BYTES> prk{};
        std::array<unsigned char, crypto_auth_hmacsha256_BYTES> okm{};
        crypto_auth_hmacsha256_state state{};
        const std::string info =
            "rageauth-v2/preauth-envelope/aes-256-gcm/v1";
        const unsigned char counter = 1;
        if (
            crypto_auth_hmacsha256_init(
                &state,
                salt.data(),
                salt.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                shared.data(),
                shared.size()
            ) != 0 ||
            crypto_auth_hmacsha256_final(&state, prk.data()) != 0 ||
            crypto_auth_hmacsha256_init(
                &state,
                prk.data(),
                prk.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                reinterpret_cast<const unsigned char*>(info.data()),
                info.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(&state, &counter, 1) != 0 ||
            crypto_auth_hmacsha256_final(&state, okm.data()) != 0
        ) {
            sodium_memzero(&state, sizeof(state));
            sodium_memzero(prk.data(), prk.size());
            sodium_memzero(okm.data(), okm.size());
            throw GatewayError(
                0,
                "Unable to derive the pre-authentication key",
                "crypto_failed"
            );
        }
        std::vector<unsigned char> output(okm.begin(), okm.end());
        sodium_memzero(&state, sizeof(state));
        sodium_memzero(prk.data(), prk.size());
        sodium_memzero(okm.data(), okm.size());
        return output;
    }

    void start_presence_heartbeat(const HardwareIds& hardware) {
        if (!config_.auto_presence_heartbeat) {
            return;
        }
        std::lock_guard<std::mutex> lifecycle_lock(
            heartbeat_lifecycle_mutex_
        );
        if (heartbeat_thread_.joinable()) {
            throw std::logic_error(
                "The presence heartbeat worker is already running"
            );
        }
        {
            std::lock_guard<std::mutex> lock(heartbeat_mutex_);
            heartbeat_stop_requested_ = false;
        }
        heartbeat_thread_ = std::thread([this, hardware]() {
            long interval_seconds = config_.presence_heartbeat_seconds;
            std::unique_lock<std::mutex> heartbeat_lock(heartbeat_mutex_);
            while (!heartbeat_cv_.wait_for(
                heartbeat_lock,
                std::chrono::seconds(interval_seconds),
                [this]() { return heartbeat_stop_requested_; }
            )) {
                heartbeat_lock.unlock();
                bool permanent_failure = false;
                try {
                    const auto status = heartbeat(hardware);
                    interval_seconds = std::clamp<long>(
                        status.next_heartbeat_seconds,
                        10,
                        60
                    );
                } catch (const GatewayError& error) {
                    permanent_failure = is_permanent_presence_failure(error);
                } catch (...) {
                    // A temporary local or network failure makes presence age out
                    // server-side. The worker retries without weakening auth checks.
                }

                if (permanent_failure) {
                    std::lock_guard<std::recursive_mutex> session_lock(session_mutex_);
                    clear_session_secrets();
                    clear_all_pending_maintenance_restarts();
                }

                heartbeat_lock.lock();
                if (permanent_failure) {
                    heartbeat_stop_requested_ = true;
                    break;
                }
            }
        });
    }

    void stop_presence_heartbeat() noexcept {
        std::lock_guard<std::mutex> lifecycle_lock(
            heartbeat_lifecycle_mutex_
        );
        {
            std::lock_guard<std::mutex> lock(heartbeat_mutex_);
            heartbeat_stop_requested_ = true;
        }
        heartbeat_cv_.notify_all();
        if (!heartbeat_thread_.joinable()) {
            return;
        }
        if (heartbeat_thread_.get_id() == std::this_thread::get_id()) {
            std::terminate();
        }
        try {
            heartbeat_thread_.join();
        } catch (...) {
            std::terminate();
        }
    }

    static bool is_permanent_presence_failure(const GatewayError& error) {
        return error.status_code() == 401 ||
            error.status_code() == 403 ||
            error.status_code() == 423;
    }

    static size_t write_callback(void* contents, size_t size, size_t nmemb, void* userp) {
        auto* output = static_cast<ResponseBuffer*>(userp);
        if (size != 0 && nmemb > std::numeric_limits<size_t>::max() / size) {
            output->exceeded = true;
            return 0;
        }
        const size_t bytes = size * nmemb;
        if (bytes > output->max_bytes || output->body.size() > output->max_bytes - bytes) {
            output->exceeded = true;
            return 0;
        }
        output->body.append(static_cast<char*>(contents), bytes);
        return bytes;
    }

    static size_t header_callback(
        void* contents,
        size_t size,
        size_t nmemb,
        void* userp
    ) {
        auto* output = static_cast<ResponseBuffer*>(userp);
        if (size != 0 && nmemb > std::numeric_limits<size_t>::max() / size) {
            return 0;
        }
        const size_t bytes = size * nmemb;
        constexpr char request_id_header[] = "x-request-id:";
        if (bytes < sizeof(request_id_header) - 1 || bytes > 1024) {
            return bytes;
        }
        const auto* line = static_cast<const unsigned char*>(contents);
        const bool header_matches = std::equal(
            request_id_header,
            request_id_header + sizeof(request_id_header) - 1,
            line,
            [](char expected, unsigned char actual) {
                return static_cast<unsigned char>(expected) ==
                    static_cast<unsigned char>(std::tolower(actual));
            }
        );
        if (!header_matches) {
            return bytes;
        }
        size_t begin = sizeof(request_id_header) - 1;
        while (begin < bytes && (line[begin] == ' ' || line[begin] == '\t')) {
            ++begin;
        }
        size_t end = bytes;
        while (end > begin && (
            line[end - 1] == '\r' ||
            line[end - 1] == '\n' ||
            line[end - 1] == ' ' ||
            line[end - 1] == '\t'
        )) {
            --end;
        }
        if (end == begin || end - begin > 128) {
            return bytes;
        }
        const bool valid = std::all_of(
            line + begin,
            line + end,
            [](unsigned char value) {
                return std::isalnum(value) ||
                    value == '-' || value == '_' || value == '.';
            }
        );
        if (valid) {
            output->request_id.assign(
                reinterpret_cast<const char*>(line + begin),
                end - begin
            );
        }
        return bytes;
    }

    static void secure_free_headers(curl_slist*& headers) noexcept {
        for (curl_slist* node = headers; node != nullptr; node = node->next) {
            if (node->data != nullptr) {
                sodium_memzero(node->data, std::strlen(node->data));
            }
        }
        curl_slist_free_all(headers);
        headers = nullptr;
    }

    HttpResponse post_artifact_request_with_retry(
        const std::string& path,
        const nlohmann::json& request,
        const std::string& exhausted_message
    ) const {
        for (
            long attempt = 1;
            attempt <= config_.artifact_chunk_retry_attempts;
            ++attempt
        ) {
            try {
                return post_json(path, request, session_);
            } catch (const GatewayError& error) {
                const bool retryable =
                    error.code() == "network_error" ||
                    (
                        error.status_code() >= 500 &&
                        error.status_code() <= 599
                    );
                if (
                    !retryable ||
                    attempt >= config_.artifact_chunk_retry_attempts
                ) {
                    throw;
                }
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(150 * attempt)
                );
            }
        }
        throw GatewayError(
            0,
            exhausted_message,
            "artifact_download_invalid"
        );
    }

    HttpResponse post_session_rotation_with_retry(
        const nlohmann::json& request
    ) const {
        for (
            long attempt = 1;
            attempt <= config_.session_rotation_retry_attempts;
            ++attempt
        ) {
            try {
                return post_json(
                    "/v2/auth/rotate",
                    request,
                    session_
                );
            } catch (const GatewayError& error) {
                const bool retryable =
                    error.code() == "network_error" ||
                    (
                        error.status_code() >= 500 &&
                        error.status_code() <= 599
                    );
                if (
                    !retryable ||
                    attempt >= config_.session_rotation_retry_attempts
                ) {
                    throw;
                }
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(150 * attempt)
                );
            }
        }
        throw GatewayError(
            0,
            "Session rotation retry budget was exhausted",
            "session_rotation_failed"
        );
    }

    HttpResponse post_artifact_chunk_with_retry(
        const nlohmann::json& request
    ) const {
        return post_artifact_request_with_retry(
            "/v2/artifact/chunk",
            request,
            "Artifact chunk retry budget was exhausted"
        );
    }

    size_t context_file_response_limit() const {
        const size_t encoded_file =
            ((config_.max_context_file_bytes + 2) / 3) * 4;
        const size_t protected_plaintext = encoded_file + 128 * 1024;
        const size_t encoded_ciphertext =
            ((protected_plaintext + 2) / 3) * 4;
        return std::max(
            config_.max_response_bytes,
            encoded_ciphertext + 64 * 1024
        );
    }

    HttpResponse post_json(
        const std::string& path,
        const nlohmann::json& body,
        const std::string& bearer_token,
        size_t response_limit = 0
    ) const {
        if (!is_valid_request_path(path)) {
            throw GatewayError(
                0,
                "The SDK attempted to use an invalid gateway path",
                "invalid_request_path"
            );
        }

        std::unique_ptr<CURL, CurlHandleDeleter> curl(curl_easy_init());
        if (!curl) {
            throw GatewayError(0, "Failed to initialize HTTP client", "http_client_init_failed");
        }

        const size_t effective_response_limit = response_limit == 0
            ? config_.max_response_bytes
            : response_limit;
        ResponseBuffer response_buffer{
            "",
            effective_response_limit,
            false
        };
        SecureStringScope response_body_scope{response_buffer.body};
        std::string payload;
        SecureStringScope payload_scope{payload};
        std::string request_nonce;
        std::string request_timestamp;
        if (bearer_token.empty()) {
            payload = body.dump();
        } else {
            request_nonce = random_nonce();
            request_timestamp = std::to_string(current_unix_seconds());
            payload = encrypt_session_payload(
                path,
                body,
                bearer_token,
                request_nonce,
                "request"
            ).dump();
        }
        const std::string request_body_hash = sha256_hex(payload);
        struct curl_slist* headers = nullptr;
        SecureHeaderScope header_scope{headers};
        const auto append_header = [&](const std::string& value) {
            if (value.empty() ||
                value.size() > 8192 ||
                value.find('\r') != std::string::npos ||
                value.find('\n') != std::string::npos) {
                throw GatewayError(
                    0,
                    "Refused to construct an invalid HTTP request header",
                    "http_header_invalid"
                );
            }
            curl_slist* updated = curl_slist_append(headers, value.c_str());
            if (!updated) {
                throw GatewayError(
                    0,
                    "Failed to allocate HTTP request headers",
                    "http_client_init_failed"
                );
            }
            headers = updated;
        };
        append_header("Accept: application/json");
        append_header("Content-Type: application/json");
        append_header("Expect:");
        if (!bearer_token.empty()) {
            std::string authorization = "Authorization: Bearer " + bearer_token;
            try {
                append_header(authorization);
            } catch (...) {
                secure_clear(authorization);
                throw;
            }
            secure_clear(authorization);
            append_header("x-session-payload: encrypted-v2");
            auto session_headers = proof_headers(
                    path,
                    payload,
                    bearer_token,
                    request_timestamp,
                    request_nonce
                );
            try {
                for (const auto& header : session_headers) {
                    append_header(header);
                }
            } catch (...) {
                for (auto& header : session_headers) {
                    secure_clear(header);
                }
                throw;
            }
            for (auto& header : session_headers) {
                secure_clear(header);
            }
        }

        const std::string url = config_.gateway_url + path;
        const bool local_http = is_local_http_url(config_.gateway_url);
        CURLcode option_error = CURLE_OK;
        std::string option_name;
        const auto capture_option = [&](CURLcode code, const char* name) {
            if (option_error == CURLE_OK && code != CURLE_OK) {
                option_error = code;
                option_name = name;
            }
        };
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str()), "URL");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, headers), "HTTPHEADER");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_POST, 1L), "POST");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, payload.c_str()), "POSTFIELDS");
        capture_option(curl_easy_setopt(
            curl.get(),
            CURLOPT_POSTFIELDSIZE_LARGE,
            static_cast<curl_off_t>(payload.size())
        ), "POSTFIELDSIZE");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, write_callback), "WRITEFUNCTION");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response_buffer), "WRITEDATA");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_HEADERFUNCTION, header_callback), "HEADERFUNCTION");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_HEADERDATA, &response_buffer), "HEADERDATA");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, config_.timeout_seconds), "TIMEOUT");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT, config_.connect_timeout_seconds), "CONNECTTIMEOUT");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_NOSIGNAL, 1L), "NOSIGNAL");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_FOLLOWLOCATION, 0L), "FOLLOWLOCATION");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_MAXREDIRS, 0L), "MAXREDIRS");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_PROTOCOLS_STR, local_http ? "http" : "https"), "PROTOCOLS");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_REDIR_PROTOCOLS_STR, local_http ? "http" : "https"), "REDIR_PROTOCOLS");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_DISALLOW_USERNAME_IN_URL, 1L), "DISALLOW_USERNAME");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_UNRESTRICTED_AUTH, 0L), "UNRESTRICTED_AUTH");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_NETRC, CURL_NETRC_IGNORED), "NETRC");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_PATH_AS_IS, 1L), "PATH_AS_IS");
        if (!config_.allow_system_proxy) {
            capture_option(curl_easy_setopt(curl.get(), CURLOPT_PROXY, ""), "PROXY");
            capture_option(curl_easy_setopt(curl.get(), CURLOPT_NOPROXY, "*"), "NOPROXY");
        }
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_TCP_KEEPALIVE, 1L), "TCP_KEEPALIVE");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1), "HTTP_VERSION");
        capture_option(curl_easy_setopt(curl.get(), CURLOPT_USERAGENT, "RageAuthLoaderGateway/2.0"), "USERAGENT");
        if (option_error != CURLE_OK) {
            throw GatewayError(
                0,
                "Failed to configure the HTTP client option " + option_name,
                "http_client_config_failed"
            );
        }

        if (!local_http) {
            if (
                curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
                curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
                curl_easy_setopt(curl.get(), CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2) != CURLE_OK ||
                curl_easy_setopt(
                    curl.get(),
                    CURLOPT_SSL_OPTIONS,
                    CURLSSLOPT_REVOKE_BEST_EFFORT
                ) != CURLE_OK
            ) {
                throw GatewayError(0, "Failed to enforce TLS verification", "tls_config_failed");
            }
            if (!config_.trusted_ca_pem.empty()) {
                curl_blob ca_blob{};
                ca_blob.data = const_cast<char*>(config_.trusted_ca_pem.data());
                ca_blob.len = config_.trusted_ca_pem.size();
                ca_blob.flags = CURL_BLOB_COPY;
                if (curl_easy_setopt(
                        curl.get(),
                        CURLOPT_CAINFO_BLOB,
                        &ca_blob
                    ) != CURLE_OK) {
                    throw GatewayError(
                        0,
                        "The HTTP client cannot load the embedded TLS CA bundle",
                        "tls_ca_unavailable"
                    );
                }
            }
        }

        std::string pin;
        if (!config_.pinned_public_key_sha256.empty()) {
            pin = normalize_spki_pinset(config_.pinned_public_key_sha256);
            if (curl_easy_setopt(curl.get(), CURLOPT_PINNEDPUBLICKEY, pin.c_str()) != CURLE_OK) {
                throw GatewayError(0, "TLS public-key pinning is unavailable", "tls_pin_unavailable");
            }
        }

        const CURLcode result = curl_easy_perform(curl.get());
        long status = 0;
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
        char* response_content_type = nullptr;
        curl_easy_getinfo(curl.get(), CURLINFO_CONTENT_TYPE, &response_content_type);
        const std::string content_type = response_content_type
            ? response_content_type
            : "";

        if (response_buffer.exceeded) {
            throw GatewayError(
                status,
                "Gateway response exceeded the configured limit",
                "response_too_large",
                "",
                "",
                response_buffer.request_id
            );
        }
        if (result == CURLE_SSL_PINNEDPUBKEYNOTMATCH) {
            throw GatewayError(0, "Gateway TLS public key did not match the configured pin", "tls_pin_mismatch");
        }
        if (result != CURLE_OK) {
            const char* transport_error = curl_easy_strerror(result);
            throw GatewayError(
                status,
                "Network request failed (libcurl " +
                    std::to_string(static_cast<int>(result)) + ": " +
                    (transport_error ? transport_error : "unknown transport error") +
                ")",
                "network_error",
                "",
                "",
                response_buffer.request_id
            );
        }
        if (status >= 200 &&
            status < 300 &&
            !is_json_content_type(content_type)) {
            throw GatewayError(
                status,
                "Gateway returned an unexpected content type",
                "invalid_gateway_content_type",
                "",
                "",
                response_buffer.request_id
            );
        }

        nlohmann::json parsed = nlohmann::json::object();
        SecureJsonScope parsed_scope{parsed};
        if (!response_buffer.body.empty()) {
            try {
                parsed = nlohmann::json::parse(response_buffer.body);
            } catch (...) {
                throw GatewayError(
                    status,
                    "Gateway returned invalid JSON",
                    "invalid_gateway_json",
                    "",
                    "",
                    response_buffer.request_id
                );
            }
        }

        bool response_was_encrypted = false;
        if (!bearer_token.empty()) {
            if (is_encrypted_envelope(
                    parsed,
                    effective_response_limit
                )) {
                parsed = decrypt_session_payload(
                    path,
                    parsed,
                    bearer_token,
                    request_nonce,
                    "response",
                    status
                );
                response_was_encrypted = true;
            } else if (config_.require_encrypted_responses && status >= 200 && status < 300) {
                throw GatewayError(
                    status,
                    "Gateway returned an unencrypted authenticated response",
                    "session_payload_missing"
                );
            }
        }

        if (status < 200 || status >= 300) {
            if (!response_was_encrypted) {
                verify_error_response_signature(
                    parsed,
                    status,
                    path,
                    request_body_hash,
                    request_nonce,
                    response_buffer.request_id
                );
            }
            const std::string code = json_string(
                parsed,
                "code",
                "gateway_rejected"
            );
            const std::string fallback_message = json_string(
                parsed,
                "error",
                "Gateway rejected the request"
            );
            const std::string message = json_string(
                parsed,
                "message",
                fallback_message
            );
            throw GatewayError(
                status,
                message,
                code,
                json_string(parsed, "title"),
                json_string(parsed, "message"),
                response_buffer.request_id
            );
        }

        return HttpResponse{
            status,
            std::move(parsed),
            std::move(response_buffer.request_id)
        };
    }

    nlohmann::json device_body(const HardwareIds& hardware) const {
        validate_hardware_ids(hardware);
        nlohmann::json body = {
            {"hardware_id", hardware.hardware_id},
            {"gpu_hardware_id", hardware.gpu_hardware_id},
            {"loader_version", config_.loader_version},
        };
        return body;
    }

    void require_session() const {
        if (session_.empty() || proof_key_.empty()) {
            throw GatewayError(401, "No active gateway session", "session_missing");
        }
    }

    void enforce_loader_online() const {
        const auto status = check_loader_status();
        if (status.status == "update") {
            throw GatewayError(
                423,
                status.message.empty() ? "Loader update required" : status.message,
                "loader_update_required",
                status.title,
                status.message
            );
        }
    }

    void rotate_if_needed(const HardwareIds& hardware) {
        if (!config_.auto_rotate_session || session_expires_at_unix_ <= 0) {
            return;
        }
        const long long rotate_at = session_expires_at_unix_ - std::max<long>(1, config_.session_rotation_window_seconds);
        if (current_unix_seconds() >= rotate_at) {
            rotate_session(hardware);
        }
    }

    void verify_loader_status_signature(const LoaderStatus& status) const {
        if (status.manifest_signature.empty()) {
            throw GatewayError(0, "Loader manifest signature is missing", "loader_manifest_signature_missing");
        }
        const auto payload = verify_compact_token(
            status.manifest_signature,
            "loader_status"
        );
        if (!status.success ||
            json_string(payload, "application_id") != config_.application_id ||
            json_string(payload, "status") != status.status ||
            json_string(payload, "title") != status.title ||
            json_string(payload, "message") != status.message ||
            json_string(payload, "revision") != status.revision ||
            json_string(payload, "updated_at") != status.updated_at ||
            (status.status != "online" && status.status != "update") ||
            !is_bounded_display_text(status.title, 1, 120, false) ||
            !is_bounded_display_text(status.message, 1, 2000, true) ||
            !is_loader_status_revision(status.revision) ||
            !is_canonical_utc_timestamp(status.updated_at)) {
            throw GatewayError(
                0,
                "Loader manifest binding is invalid",
                "loader_manifest_signature_invalid"
            );
        }
    }

    MaintenanceRestartCommand parse_maintenance_restart(
        const nlohmann::json& wire_value,
        const HardwareIds& hardware
    ) const {
        if (wire_value.is_null()) {
            return MaintenanceRestartCommand{};
        }
        if (!config_.enable_user_confirmed_maintenance_restart) {
            throw GatewayError(
                0,
                "Unexpected maintenance restart command",
                "maintenance_restart_unexpected"
            );
        }
        if (
            !has_exact_fields(wire_value, {"manifest"}) ||
            !wire_value["manifest"].is_string()
        ) {
            throw GatewayError(
                0,
                "Maintenance restart envelope is invalid",
                "maintenance_restart_manifest_invalid"
            );
        }
        const std::string manifest =
            json_string(wire_value, "manifest");
        auto payload = verify_compact_token(
            manifest,
            "maintenance_restart"
        );
        SecureJsonScope payload_guard{payload};
        const auto confirmation =
            payload.find("requires_user_confirmation");
        const auto force_apps = payload.find("force_apps_closed");
        const long long countdown =
            json_int64(payload, "countdown_seconds", -1);
        const long long command_expires_at =
            json_int64(payload, "command_expires_at", -1);
        const long long now = current_unix_seconds();
        const std::string command_id =
            json_string(payload, "command_id");
        const std::string user_id =
            json_string(payload, "user_id");
        const std::string title =
            json_string(payload, "title");
        const std::string message =
            json_string(payload, "message");
        if (
            json_string(payload, "application_id") !=
                config_.application_id ||
            !is_safe_identifier(command_id, 32, 32) ||
            !is_rageauth_user_id(user_id) ||
            json_string(payload, "session_binding") !=
                session_binding_ ||
            json_string(payload, "device_key_id") !=
                device_key_id_ ||
            json_string(payload, "hardware_id") !=
                hardware.hardware_id ||
            json_string(payload, "gpu_hardware_id") !=
                hardware.gpu_hardware_id ||
            json_string(payload, "loader_version") !=
                config_.loader_version ||
            json_string(payload, "action") != "restart" ||
            confirmation == payload.end() ||
            !confirmation->is_boolean() ||
            !confirmation->get<bool>() ||
            force_apps == payload.end() ||
            !force_apps->is_boolean() ||
            force_apps->get<bool>() ||
            !is_bounded_display_text(title, 1, 120, false) ||
            !is_bounded_display_text(message, 1, 2000, true) ||
            countdown < 30 ||
            countdown > 300 ||
            command_expires_at <= now ||
            command_expires_at >
                now + 600 + config_.server_clock_skew_seconds
        ) {
            throw GatewayError(
                0,
                "Maintenance restart command binding is invalid",
                "maintenance_restart_manifest_invalid"
            );
        }
        return MaintenanceRestartCommand{
            true,
            command_id,
            user_id,
            title,
            message,
            static_cast<long>(countdown),
            command_expires_at,
            manifest,
        };
    }

    void store_pending_maintenance_restart(
        const MaintenanceRestartCommand& command
    ) {
        std::lock_guard<std::mutex> lock(maintenance_restart_mutex_);
        if (
            pending_maintenance_restart_.available &&
            pending_maintenance_restart_.command_id !=
                command.command_id
        ) {
            throw GatewayError(
                0,
                "A different maintenance restart command is already pending",
                "maintenance_restart_conflict"
            );
        }
        pending_maintenance_restart_ = command;
    }

    void validate_pending_maintenance_restart(
        const MaintenanceRestartCommand& command
    ) const {
        std::lock_guard<std::mutex> lock(maintenance_restart_mutex_);
        if (
            !command.available ||
            !same_maintenance_restart_command(
                pending_maintenance_restart_,
                command
            )
        ) {
            throw GatewayError(
                0,
                "Maintenance restart command is not pending",
                "maintenance_restart_not_pending"
            );
        }
    }

    void clear_pending_maintenance_restart(
        const std::string& command_id
    ) {
        std::lock_guard<std::mutex> lock(maintenance_restart_mutex_);
        if (
            pending_maintenance_restart_.available &&
            pending_maintenance_restart_.command_id == command_id
        ) {
            pending_maintenance_restart_ =
                MaintenanceRestartCommand{};
        }
    }

    void clear_all_pending_maintenance_restarts() {
        std::lock_guard<std::mutex> lock(maintenance_restart_mutex_);
        pending_maintenance_restart_ = MaintenanceRestartCommand{};
    }

    static bool same_maintenance_restart_command(
        const MaintenanceRestartCommand& left,
        const MaintenanceRestartCommand& right
    ) {
        return
            left.available &&
            right.available &&
            left.command_id == right.command_id &&
            left.user_id == right.user_id &&
            left.title == right.title &&
            left.message == right.message &&
            left.countdown_seconds == right.countdown_seconds &&
            left.command_expires_at == right.command_expires_at &&
            left.manifest == right.manifest;
    }

    static bool schedule_non_forced_windows_restart(
        const MaintenanceRestartCommand& command
    ) {
#ifdef _WIN32
        if (
            !command.available ||
            command.countdown_seconds < 30 ||
            command.countdown_seconds > 300
        ) {
            return false;
        }
        HANDLE token = nullptr;
        if (
            !OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &token
            )
        ) {
            return false;
        }
        LUID shutdown_luid{};
        if (!LookupPrivilegeValueW(
                nullptr,
                L"SeShutdownPrivilege",
                &shutdown_luid
            )) {
            CloseHandle(token);
            return false;
        }
        TOKEN_PRIVILEGES requested{};
        requested.PrivilegeCount = 1;
        requested.Privileges[0].Luid = shutdown_luid;
        requested.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        TOKEN_PRIVILEGES previous{};
        DWORD previous_size = sizeof(previous);
        SetLastError(ERROR_SUCCESS);
        const BOOL adjusted = AdjustTokenPrivileges(
            token,
            FALSE,
            &requested,
            sizeof(previous),
            &previous,
            &previous_size
        );
        const DWORD adjustment_error = GetLastError();
        if (
            !adjusted ||
            adjustment_error == ERROR_NOT_ALL_ASSIGNED
        ) {
            CloseHandle(token);
            return false;
        }

        const std::wstring message = utf8_to_wide(
            "RageAuth maintenance restart: " + command.message
        );
#ifdef _MSC_VER
#pragma warning(suppress : 28159)
#endif
        const BOOL scheduled = InitiateSystemShutdownExW(
            nullptr,
            const_cast<wchar_t*>(message.c_str()),
            static_cast<DWORD>(command.countdown_seconds),
            FALSE,
            TRUE,
            SHTDN_REASON_MAJOR_APPLICATION |
                SHTDN_REASON_MINOR_MAINTENANCE |
                SHTDN_REASON_FLAG_PLANNED
        );
        AdjustTokenPrivileges(
            token,
            FALSE,
            &previous,
            0,
            nullptr,
            nullptr
        );
        CloseHandle(token);
        return scheduled == TRUE;
#else
        (void)command;
        return false;
#endif
    }

    static std::wstring utf8_to_wide(const std::string& value) {
#ifdef _WIN32
        if (value.empty()) {
            return L"";
        }
        if (value.size() >
            static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw GatewayError(
                0,
                "Display text is oversized",
                "maintenance_restart_display_invalid"
            );
        }
        const int required = MultiByteToWideChar(
            CP_UTF8,
            MB_ERR_INVALID_CHARS,
            value.data(),
            static_cast<int>(value.size()),
            nullptr,
            0
        );
        if (required <= 0) {
            throw GatewayError(
                0,
                "Display text is not valid UTF-8",
                "maintenance_restart_display_invalid"
            );
        }
        std::wstring output(static_cast<size_t>(required), L'\0');
        if (
            MultiByteToWideChar(
                CP_UTF8,
                MB_ERR_INVALID_CHARS,
                value.data(),
                static_cast<int>(value.size()),
                output.data(),
                required
            ) != required
        ) {
            throw GatewayError(
                0,
                "Unable to prepare restart display text",
                "maintenance_restart_display_invalid"
            );
        }
        return output;
#else
        (void)value;
        return L"";
#endif
    }

    void verify_error_response_signature(
        const nlohmann::json& response,
        long status,
        const std::string& path,
        const std::string& request_body_hash,
        const std::string& request_nonce,
        const std::string& support_id
    ) const {
        if (!response.is_object() ||
            !response.contains("error_proof") ||
            !response["error_proof"].is_string()) {
            throw GatewayError(
                status,
                "Gateway error response signature is missing",
                "error_response_signature_missing",
                "",
                "",
                support_id
            );
        }
        if (!valid_plaintext_error_response(response)) {
            throw GatewayError(
                status,
                "Gateway error response schema is invalid",
                "error_response_schema_invalid",
                "",
                "",
                support_id
            );
        }
        const auto proof = verify_compact_token(
            response["error_proof"].get<std::string>(),
            "error_response"
        );
        const auto string_value = [&response](const char* name) {
            const auto iterator = response.find(name);
            return iterator != response.end() && iterator->is_string()
                ? iterator->get<std::string>()
                : std::string();
        };
        if (
            json_string(proof, "application_id") != config_.application_id ||
            json_string(proof, "method") != "POST" ||
            json_string(proof, "path") != path ||
            json_int64(proof, "status_code") != status ||
            json_string(proof, "request_body_sha256") != request_body_hash ||
            json_string(proof, "request_nonce") != request_nonce ||
            json_string(proof, "code") != string_value("code") ||
            json_string(proof, "error") != string_value("error") ||
            json_string(proof, "title") != string_value("title") ||
            json_string(proof, "message") != string_value("message")
        ) {
            throw GatewayError(
                status,
                "Gateway error response binding is invalid",
                "error_response_signature_invalid",
                "",
                "",
                support_id
            );
        }
    }

    static bool valid_plaintext_error_response(
        const nlohmann::json& response
    ) {
        if (!response.is_object()) {
            return false;
        }
        const auto success = response.find("success");
        const auto error = response.find("error");
        const auto proof = response.find("error_proof");
        if (
            success == response.end() ||
            !success->is_boolean() ||
            success->get<bool>() ||
            error == response.end() ||
            !error->is_string() ||
            proof == response.end() ||
            !proof->is_string()
        ) {
            return false;
        }

        const std::string code = json_string(response, "code");
        if (code == "loader_update_required") {
            if (!has_exact_fields(response, {
                    "success",
                    "error",
                    "code",
                    "status",
                    "title",
                    "message",
                    "revision",
                    "updated_at",
                    "manifest",
                    "manifest_signature",
                    "error_proof",
                }) ||
                json_string(response, "status") != "update" ||
                !is_bounded_display_text(
                    json_string(response, "title"),
                    1,
                    120,
                    false
                ) ||
                !is_bounded_display_text(
                    json_string(response, "message"),
                    1,
                    2000,
                    true
                ) ||
                json_string(response, "error") !=
                    json_string(response, "message") ||
                !is_loader_status_revision(
                    json_string(response, "revision")
                ) ||
                !is_canonical_utc_timestamp(
                    json_string(response, "updated_at")
                )) {
                return false;
            }

            const auto manifest = response.find("manifest");
            if (
                manifest == response.end() ||
                !has_exact_fields(*manifest, {
                    "schema",
                    "status",
                    "title",
                    "message",
                    "revision",
                    "updated_at",
                }) ||
                json_string(*manifest, "schema") !=
                    "rageauth.loader.manifest.v1" ||
                json_string(*manifest, "status") != "update" ||
                json_string(*manifest, "title") !=
                    json_string(response, "title") ||
                json_string(*manifest, "message") !=
                    json_string(response, "message") ||
                json_string(*manifest, "revision") !=
                    json_string(response, "revision") ||
                json_string(*manifest, "updated_at") !=
                    json_string(response, "updated_at")
            ) {
                return false;
            }
            const std::string manifest_signature =
                json_string(response, "manifest_signature");
            return manifest_signature.size() == 58 &&
                starts_with(
                    manifest_signature,
                    "v1,hmac-sha256,"
                ) &&
                is_base64url(manifest_signature.substr(15), 32);
        }

        const bool standard_without_code = has_exact_fields(response, {
            "success",
            "error",
            "error_proof",
        });
        const bool standard_with_code = has_exact_fields(response, {
            "success",
            "error",
            "code",
            "error_proof",
        });
        if (!standard_without_code && !standard_with_code) {
            return false;
        }
        if (
            !is_bounded_display_text(
                json_string(response, "error"),
                1,
                1000,
                false
            ) ||
            (
                standard_with_code &&
                !is_error_code(code)
            )
        ) {
            return false;
        }
        return true;
    }

    std::vector<std::string> proof_headers(
        const std::string& path,
        const std::string& payload,
        const std::string& bearer_token,
        const std::string& timestamp,
        const std::string& nonce
    ) const {
        if (proof_key_.empty()) {
            throw GatewayError(401, "No active gateway session proof key", "session_signature_missing");
        }

        const std::string canonical =
            "POST\n" + path + "\n" + sha256_hex(payload) + "\n" + timestamp + "\n" + nonce + "\n" + bearer_token;
        const std::string signature = "v1,hmac-sha256," + hmac_sha256_base64url(proof_key_, canonical);

        return {
            "x-session-timestamp: " + timestamp,
            "x-session-nonce: " + nonce,
            "x-session-signature: " + signature,
        };
    }

    static bool constant_time_equal(const std::string& left, const std::string& right) {
        if (left.size() != right.size()) {
            return false;
        }
        unsigned char diff = 0;
        for (size_t index = 0; index < left.size(); ++index) {
            diff |= static_cast<unsigned char>(left[index] ^ right[index]);
        }
        return diff == 0;
    }

    static long long current_unix_seconds() {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();
    }

    static std::string base64url_encode(const std::vector<unsigned char>& bytes) {
        static constexpr char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        std::string output;
        output.reserve(((bytes.size() + 2) / 3) * 4);

        size_t i = 0;
        while (i + 3 <= bytes.size()) {
            const unsigned int value =
                (static_cast<unsigned int>(bytes[i]) << 16) |
                (static_cast<unsigned int>(bytes[i + 1]) << 8) |
                static_cast<unsigned int>(bytes[i + 2]);
            output.push_back(table[(value >> 18) & 0x3F]);
            output.push_back(table[(value >> 12) & 0x3F]);
            output.push_back(table[(value >> 6) & 0x3F]);
            output.push_back(table[value & 0x3F]);
            i += 3;
        }

        const size_t remaining = bytes.size() - i;
        if (remaining == 1) {
            const unsigned int value = static_cast<unsigned int>(bytes[i]) << 16;
            output.push_back(table[(value >> 18) & 0x3F]);
            output.push_back(table[(value >> 12) & 0x3F]);
        } else if (remaining == 2) {
            const unsigned int value =
                (static_cast<unsigned int>(bytes[i]) << 16) |
                (static_cast<unsigned int>(bytes[i + 1]) << 8);
            output.push_back(table[(value >> 18) & 0x3F]);
            output.push_back(table[(value >> 12) & 0x3F]);
            output.push_back(table[(value >> 6) & 0x3F]);
        }

        return output;
    }

    static std::vector<unsigned char> base64url_decode(const std::string& input) {
        if (input.empty() || input.size() % 4 == 1) {
            throw GatewayError(
                0,
                "Invalid base64url value",
                "crypto_failed"
            );
        }
        std::vector<unsigned char> output;
        output.reserve(input.size());
        std::uint32_t accumulator = 0;
        unsigned int bits = 0;
        for (char ch : input) {
            const int value = base64url_value(ch);
            if (value < 0) {
                throw GatewayError(0, "Invalid base64url value", "crypto_failed");
            }
            accumulator =
                (accumulator << 6) |
                static_cast<std::uint32_t>(value);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                output.push_back(static_cast<unsigned char>(
                    (accumulator >> bits) & 0xFFU
                ));
                accumulator = bits == 0
                    ? 0
                    : accumulator & ((1U << bits) - 1U);
            }
        }
        if (bits >= 6 || accumulator != 0) {
            sodium_memzero(output.data(), output.size());
            throw GatewayError(
                0,
                "Non-canonical base64url value",
                "crypto_failed"
            );
        }
        return output;
    }

    static std::string bytes_to_hex(const std::vector<unsigned char>& bytes) {
        std::ostringstream stream;
        stream << std::hex << std::setfill('0');
        for (unsigned char byte : bytes) {
            stream << std::setw(2) << static_cast<int>(byte);
        }
        return stream.str();
    }

    static bool is_pre_auth_envelope(const nlohmann::json& value) {
        if (!value.is_object() ||
            value.size() != 5 ||
            !value.contains("enc") ||
            !value.contains("alg") ||
            !value.contains("iv") ||
            !value.contains("ciphertext") ||
            !value.contains("tag") ||
            !value["enc"].is_string() ||
            !value["alg"].is_string() ||
            !value["iv"].is_string() ||
            !value["ciphertext"].is_string() ||
            !value["tag"].is_string()) {
            return false;
        }
        const std::string iv = value["iv"].get<std::string>();
        const std::string ciphertext = value["ciphertext"].get<std::string>();
        const std::string tag = value["tag"].get<std::string>();
        return value["enc"].get<std::string>() == "v2-preauth" &&
            value["alg"].get<std::string>() == "aes-256-gcm" &&
            iv.size() == 16 &&
            tag.size() == 22 &&
            !ciphertext.empty() &&
            ciphertext.size() <= 1'100'000 &&
            is_base64url(iv) &&
            is_base64url(ciphertext) &&
            is_base64url(tag);
    }

    static nlohmann::json padded_pre_auth_payload(
        const nlohmann::json& payload,
        const std::string& challenge_id
    ) {
        nlohmann::json wrapped = {
            {"version", 2},
            {"challenge_id", challenge_id},
            {"payload", payload},
            {"padding", ""},
        };
        const size_t base_length = wrapped.dump().size();
        const std::vector<size_t> buckets = {
            4 * 1024,
            8 * 1024,
            16 * 1024,
            32 * 1024,
            64 * 1024,
            128 * 1024,
            256 * 1024,
            512 * 1024,
            768 * 1024,
        };
        std::vector<size_t> eligible;
        for (const size_t bucket : buckets) {
            if (bucket >= base_length + 32) {
                eligible.push_back(bucket);
            }
        }
        if (eligible.empty()) {
            throw GatewayError(
                0,
                "Login request exceeds the pre-authentication envelope limit",
                "preauth_payload_too_large"
            );
        }

        auto selector = random_bytes(2);
        const size_t candidate_count = std::min<size_t>(2, eligible.size());
        const size_t bucket = eligible[selector[0] % candidate_count];
        const size_t target_length = std::min<size_t>(
            768 * 1024,
            bucket + (selector[1] % 65)
        );
        sodium_memzero(selector.data(), selector.size());
        const size_t padding_length = std::max<size_t>(
            32,
            target_length - base_length
        );
        auto padding_bytes = random_bytes(
            ((padding_length * 3) / 4) + 2
        );
        std::string padding = base64url_encode(padding_bytes);
        sodium_memzero(padding_bytes.data(), padding_bytes.size());
        padding.resize(padding_length);
        wrapped["padding"] = std::move(padding);
        return wrapped;
    }

    static nlohmann::json unwrap_pre_auth_payload(
        const nlohmann::json& wrapped,
        const std::string& challenge_id
    ) {
        if (!wrapped.is_object() ||
            wrapped.size() != 4 ||
            !wrapped.contains("version") ||
            !wrapped.contains("challenge_id") ||
            !wrapped.contains("payload") ||
            !wrapped.contains("padding") ||
            json_int64(wrapped, "version") != 2 ||
            json_string(wrapped, "challenge_id") != challenge_id ||
            !wrapped["padding"].is_string()) {
            throw GatewayError(
                0,
                "Gateway pre-authentication response binding is invalid",
                "preauth_payload_invalid"
            );
        }
        const std::string padding = wrapped["padding"].get<std::string>();
        if (padding.size() < 32 ||
            padding.size() > 768 * 1024 ||
            !is_safe_identifier(padding, 32, 768 * 1024)) {
            throw GatewayError(
                0,
                "Gateway pre-authentication response padding is invalid",
                "preauth_payload_invalid"
            );
        }
        return wrapped["payload"];
    }

    static nlohmann::json encrypt_pre_auth_payload(
        const nlohmann::json& payload,
        const std::vector<unsigned char>& key,
        const std::string& challenge,
        const std::string& challenge_id,
        const std::string& direction
    ) {
        if (key.size() != 32) {
            throw GatewayError(
                0,
                "Invalid pre-authentication encryption key",
                "crypto_failed"
            );
        }
        auto iv = random_bytes(12);
        std::vector<unsigned char> tag;
        std::string serialized =
            padded_pre_auth_payload(payload, challenge_id).dump();
        std::vector<unsigned char> plaintext(
            serialized.begin(),
            serialized.end()
        );
        secure_clear(serialized);
        std::vector<unsigned char> ciphertext;
        try {
            ciphertext = aes_gcm_encrypt(
                key,
                iv,
                pre_auth_aad(direction, challenge),
                plaintext,
                tag
            );
        } catch (...) {
            sodium_memzero(iv.data(), iv.size());
            sodium_memzero(plaintext.data(), plaintext.size());
            sodium_memzero(tag.data(), tag.size());
            throw;
        }
        sodium_memzero(plaintext.data(), plaintext.size());
        const std::string encoded_iv = base64url_encode(iv);
        const std::string encoded_ciphertext = base64url_encode(ciphertext);
        const std::string encoded_tag = base64url_encode(tag);
        sodium_memzero(iv.data(), iv.size());
        sodium_memzero(ciphertext.data(), ciphertext.size());
        sodium_memzero(tag.data(), tag.size());
        return {
            {"enc", "v2-preauth"},
            {"alg", "aes-256-gcm"},
            {"iv", encoded_iv},
            {"ciphertext", encoded_ciphertext},
            {"tag", encoded_tag},
        };
    }

    static nlohmann::json decrypt_pre_auth_payload(
        const nlohmann::json& envelope,
        const std::vector<unsigned char>& key,
        const std::string& challenge,
        const std::string& challenge_id,
        const std::string& direction,
        long response_status
    ) {
        if (key.size() != 32 || !is_pre_auth_envelope(envelope)) {
            throw GatewayError(
                0,
                "Gateway pre-authentication response is invalid",
                "preauth_payload_invalid"
            );
        }
        std::vector<unsigned char> iv;
        std::vector<unsigned char> ciphertext;
        std::vector<unsigned char> tag;
        std::vector<unsigned char> plaintext;
        try {
            iv = base64url_decode(json_string(envelope, "iv"));
            ciphertext = base64url_decode(
                json_string(envelope, "ciphertext")
            );
            tag = base64url_decode(json_string(envelope, "tag"));
            if (iv.size() != 12 || tag.size() != 16) {
                throw GatewayError(
                    0,
                    "Gateway pre-authentication response is malformed",
                    "preauth_payload_invalid"
                );
            }
            plaintext = aes_gcm_decrypt(
                key,
                iv,
                pre_auth_aad(
                    direction,
                    challenge,
                    response_status
                ),
                ciphertext,
                tag
            );
        } catch (...) {
            sodium_memzero(iv.data(), iv.size());
            sodium_memzero(ciphertext.data(), ciphertext.size());
            sodium_memzero(tag.data(), tag.size());
            sodium_memzero(plaintext.data(), plaintext.size());
            throw GatewayError(
                0,
                "Gateway pre-authentication response authentication failed",
                "preauth_payload_invalid"
            );
        }
        sodium_memzero(iv.data(), iv.size());
        sodium_memzero(ciphertext.data(), ciphertext.size());
        sodium_memzero(tag.data(), tag.size());
        std::string serialized(plaintext.begin(), plaintext.end());
        sodium_memzero(plaintext.data(), plaintext.size());
        nlohmann::json parsed;
        try {
            parsed = nlohmann::json::parse(serialized);
        } catch (...) {
            secure_clear(serialized);
            throw GatewayError(
                0,
                "Gateway returned invalid encrypted login JSON",
                "invalid_gateway_json"
            );
        }
        secure_clear(serialized);
        SecureJsonScope parsed_guard{parsed};
        return unwrap_pre_auth_payload(parsed, challenge_id);
    }

    static std::string pre_auth_aad(
        const std::string& direction,
        const std::string& challenge,
        long response_status = 0
    ) {
        std::string aad =
            "rageauth-v2/preauth-envelope/v1\n" +
            direction + "\nPOST\n/v2/auth/login\n" + challenge;
        if (direction == "response") {
            if (response_status < 100 || response_status > 599) {
                throw GatewayError(
                    0,
                    "Invalid pre-authentication response status",
                    "preauth_payload_invalid"
                );
            }
            aad += "\n" + std::to_string(response_status);
        }
        return aad;
    }

    static bool is_encrypted_envelope(
        const nlohmann::json& value,
        size_t maximum_encoded_ciphertext
    ) {
        if (!value.is_object() ||
            value.size() != 5 ||
            !value.contains("enc") ||
            !value.contains("alg") ||
            !value.contains("iv") ||
            !value.contains("ciphertext") ||
            !value.contains("tag") ||
            !value["enc"].is_string() ||
            !value["alg"].is_string() ||
            !value["iv"].is_string() ||
            !value["ciphertext"].is_string() ||
            !value["tag"].is_string()) {
            return false;
        }
        const std::string iv = value["iv"].get<std::string>();
        const std::string ciphertext = value["ciphertext"].get<std::string>();
        const std::string tag = value["tag"].get<std::string>();
        return value["enc"].get<std::string>() == "v2" &&
            value["alg"].get<std::string>() == "aes-256-gcm" &&
            iv.size() == 16 &&
            tag.size() == 22 &&
            !ciphertext.empty() &&
            ciphertext.size() <= maximum_encoded_ciphertext &&
            is_base64url(iv) &&
            is_base64url(ciphertext) &&
            is_base64url(tag);
    }

    static nlohmann::json padded_session_payload(
        const nlohmann::json& payload,
        const std::string& request_nonce
    ) {
        nlohmann::json wrapped = {
            {"version", 2},
            {"request_nonce", request_nonce},
            {"payload", payload},
            {"padding", ""},
        };
        const size_t base_length = wrapped.dump().size();
        const std::vector<size_t> buckets = {
            512,
            1024,
            2048,
            4096,
            8192,
        };
        std::vector<size_t> eligible;
        for (const size_t bucket : buckets) {
            if (bucket >= base_length + 16) {
                eligible.push_back(bucket);
            }
        }
        if (eligible.empty()) {
            throw GatewayError(
                0,
                "Protected request exceeds the envelope limit",
                "session_payload_too_large"
            );
        }

        auto selector = random_bytes(2);
        const size_t candidate_count = std::min<size_t>(2, eligible.size());
        const size_t bucket = eligible[selector[0] % candidate_count];
        const size_t target_length = std::min<size_t>(
            MAX_SESSION_REQUEST_PLAINTEXT_BYTES,
            bucket + (selector[1] % 65)
        );
        sodium_memzero(selector.data(), selector.size());
        const size_t padding_length = std::max<size_t>(
            16,
            target_length - base_length
        );
        auto padding_bytes = random_bytes(
            ((padding_length * 3) / 4) + 2
        );
        std::string padding = base64url_encode(padding_bytes);
        sodium_memzero(padding_bytes.data(), padding_bytes.size());
        padding.resize(padding_length);
        wrapped["padding"] = std::move(padding);
        return wrapped;
    }

    static nlohmann::json unwrap_padded_session_payload(
        const nlohmann::json& wrapped,
        const std::string& request_nonce
    ) {
        if (!wrapped.is_object() ||
            wrapped.size() != 4 ||
            !wrapped.contains("version") ||
            !wrapped.contains("request_nonce") ||
            !wrapped.contains("payload") ||
            !wrapped.contains("padding") ||
            json_int64(wrapped, "version") != 2 ||
            json_string(wrapped, "request_nonce") != request_nonce ||
            !wrapped["padding"].is_string()) {
            throw GatewayError(
                0,
                "Gateway response binding is invalid",
                "session_payload_invalid"
            );
        }
        const std::string padding = wrapped["padding"].get<std::string>();
        if (padding.size() < 16 ||
            padding.size() > 256 * 1024 ||
            !is_safe_identifier(padding, 16, 256 * 1024)) {
            throw GatewayError(
                0,
                "Gateway response padding is invalid",
                "session_payload_invalid"
            );
        }
        return wrapped["payload"];
    }

    nlohmann::json encrypt_session_payload(
        const std::string& path,
        const nlohmann::json& payload,
        const std::string& bearer_token,
        const std::string& request_nonce,
        const std::string& direction
    ) const {
        auto key = derive_envelope_key(bearer_token, "rageauth-loader-gateway/request/v2");
        auto iv = random_bytes(12);
        std::vector<unsigned char> tag;
        std::string serialized = padded_session_payload(payload, request_nonce).dump();
        std::vector<unsigned char> plaintext_bytes(
            serialized.begin(),
            serialized.end()
        );
        secure_clear(serialized);
        std::vector<unsigned char> ciphertext;
        try {
            ciphertext = aes_gcm_encrypt(
                key,
                iv,
                envelope_aad(direction, path, bearer_token, request_nonce),
                plaintext_bytes,
                tag
            );
        } catch (...) {
            sodium_memzero(key.data(), key.size());
            sodium_memzero(plaintext_bytes.data(), plaintext_bytes.size());
            throw;
        }
        sodium_memzero(key.data(), key.size());
        sodium_memzero(plaintext_bytes.data(), plaintext_bytes.size());
        const std::string encoded_iv = base64url_encode(iv);
        const std::string encoded_ciphertext = base64url_encode(ciphertext);
        const std::string encoded_tag = base64url_encode(tag);
        sodium_memzero(iv.data(), iv.size());
        sodium_memzero(ciphertext.data(), ciphertext.size());
        sodium_memzero(tag.data(), tag.size());
        return {
            {"enc", "v2"},
            {"alg", "aes-256-gcm"},
            {"iv", encoded_iv},
            {"ciphertext", encoded_ciphertext},
            {"tag", encoded_tag},
        };
    }

    nlohmann::json decrypt_session_payload(
        const std::string& path,
        const nlohmann::json& envelope,
        const std::string& bearer_token,
        const std::string& request_nonce,
        const std::string& direction,
        long response_status
    ) const {
        auto key = derive_envelope_key(bearer_token, "rageauth-loader-gateway/response/v2");
        std::vector<unsigned char> plaintext;
        std::vector<unsigned char> iv;
        std::vector<unsigned char> ciphertext;
        std::vector<unsigned char> tag;
        try {
            iv = base64url_decode(json_string(envelope, "iv"));
            ciphertext = base64url_decode(json_string(envelope, "ciphertext"));
            tag = base64url_decode(json_string(envelope, "tag"));
            plaintext = aes_gcm_decrypt(
                key,
                iv,
                envelope_aad(
                    direction,
                    path,
                    bearer_token,
                    request_nonce,
                    response_status
                ),
                ciphertext,
                tag
            );
        } catch (...) {
            sodium_memzero(key.data(), key.size());
            sodium_memzero(iv.data(), iv.size());
            sodium_memzero(ciphertext.data(), ciphertext.size());
            sodium_memzero(tag.data(), tag.size());
            throw GatewayError(
                0,
                "Gateway encrypted response authentication failed",
                "session_payload_invalid"
            );
        }
        sodium_memzero(key.data(), key.size());
        sodium_memzero(iv.data(), iv.size());
        sodium_memzero(ciphertext.data(), ciphertext.size());
        sodium_memzero(tag.data(), tag.size());
        std::string serialized(plaintext.begin(), plaintext.end());
        nlohmann::json parsed;
        try {
            parsed = nlohmann::json::parse(serialized);
        } catch (...) {
            secure_clear(serialized);
            sodium_memzero(plaintext.data(), plaintext.size());
            throw GatewayError(0, "Gateway returned invalid encrypted JSON", "invalid_gateway_json");
        }
        secure_clear(serialized);
        sodium_memzero(plaintext.data(), plaintext.size());
        SecureJsonScope parsed_guard{parsed};
        return unwrap_padded_session_payload(parsed, request_nonce);
    }

    std::vector<unsigned char> derive_envelope_key(const std::string& bearer_token, const std::string& info) const {
        std::array<unsigned char, crypto_auth_hmacsha256_BYTES> prk{};
        std::array<unsigned char, crypto_auth_hmacsha256_BYTES> okm{};
        crypto_auth_hmacsha256_state state{};
        if (crypto_auth_hmacsha256_init(
                &state,
                reinterpret_cast<const unsigned char*>(bearer_token.data()),
                bearer_token.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                reinterpret_cast<const unsigned char*>(proof_key_.data()),
                proof_key_.size()
            ) != 0 ||
            crypto_auth_hmacsha256_final(&state, prk.data()) != 0) {
            sodium_memzero(&state, sizeof(state));
            sodium_memzero(prk.data(), prk.size());
            throw GatewayError(0, "Failed to derive payload encryption key", "crypto_failed");
        }
        const unsigned char counter = 1;
        if (
            crypto_auth_hmacsha256_init(
                &state,
                prk.data(),
                prk.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                reinterpret_cast<const unsigned char*>(info.data()),
                info.size()
            ) != 0 ||
            crypto_auth_hmacsha256_update(
                &state,
                &counter,
                1
            ) != 0 ||
            crypto_auth_hmacsha256_final(&state, okm.data()) != 0
        ) {
            sodium_memzero(&state, sizeof(state));
            sodium_memzero(prk.data(), prk.size());
            sodium_memzero(okm.data(), okm.size());
            throw GatewayError(
                0,
                "Failed to derive payload encryption key",
                "crypto_failed"
            );
        }
        std::vector<unsigned char> output(okm.begin(), okm.end());
        sodium_memzero(&state, sizeof(state));
        sodium_memzero(prk.data(), prk.size());
        sodium_memzero(okm.data(), okm.size());
        return output;
    }

    static std::string envelope_aad(
        const std::string& direction,
        const std::string& path,
        const std::string& bearer_token,
        const std::string& request_nonce,
        long response_status = 0
    ) {
        std::string aad =
            direction + "\nPOST\n" + path + "\n" + bearer_token + "\n" +
            request_nonce;
        if (direction == "response") {
            if (response_status < 100 || response_status > 599) {
                throw GatewayError(
                    0,
                    "Invalid encrypted response status",
                    "session_payload_invalid"
                );
            }
            aad += "\n" + std::to_string(response_status);
        }
        return aad;
    }

    static int base64url_value(char ch) {
        if (ch >= 'A' && ch <= 'Z') {
            return ch - 'A';
        }
        if (ch >= 'a' && ch <= 'z') {
            return ch - 'a' + 26;
        }
        if (ch >= '0' && ch <= '9') {
            return ch - '0' + 52;
        }
        if (ch == '-') {
            return 62;
        }
        if (ch == '_') {
            return 63;
        }
        return -1;
    }

#ifdef _WIN32
    struct BCryptAlgorithmScope {
        BCRYPT_ALG_HANDLE handle = nullptr;

        ~BCryptAlgorithmScope() noexcept {
            if (handle != nullptr) {
                BCryptCloseAlgorithmProvider(handle, 0);
            }
        }
    };

    struct BCryptHashScope {
        BCRYPT_HASH_HANDLE handle = nullptr;

        ~BCryptHashScope() noexcept {
            if (handle != nullptr) {
                BCryptDestroyHash(handle);
            }
        }
    };

    struct BCryptKeyScope {
        BCRYPT_KEY_HANDLE handle = nullptr;

        ~BCryptKeyScope() noexcept {
            if (handle != nullptr) {
                BCryptDestroyKey(handle);
            }
        }
    };

    static std::vector<unsigned char> bcrypt_hash(
        LPCWSTR algorithm_name,
        const std::string& data,
        const std::string* key
    ) {
        if (
            data.size() > std::numeric_limits<ULONG>::max() ||
            (key != nullptr &&
                key->size() > std::numeric_limits<ULONG>::max())
        ) {
            throw GatewayError(
                0,
                "Crypto input exceeds the platform limit",
                "crypto_failed"
            );
        }
        BCryptAlgorithmScope algorithm_handle;
        DWORD object_length = 0;
        DWORD hash_length = 0;
        DWORD result_size = 0;
        const ULONG flags = key ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0;

        if (BCryptOpenAlgorithmProvider(
                &algorithm_handle.handle,
                algorithm_name,
                nullptr,
                flags
            ) != 0) {
            throw GatewayError(0, "Failed to open crypto provider", "crypto_failed");
        }

        if (
            BCryptGetProperty(
                algorithm_handle.handle,
                BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&object_length),
                sizeof(object_length),
                &result_size,
                0
            ) != 0 ||
            BCryptGetProperty(
                algorithm_handle.handle,
                BCRYPT_HASH_LENGTH,
                reinterpret_cast<PUCHAR>(&hash_length),
                sizeof(hash_length),
                &result_size,
                0
            ) != 0 ||
            object_length == 0 ||
            object_length > 1024 * 1024 ||
            hash_length != 32
        ) {
            throw GatewayError(
                0,
                "Failed to inspect the crypto provider",
                "crypto_failed"
            );
        }

        std::vector<unsigned char> object(object_length);
        SecureBytesScope object_guard{object};
        std::vector<unsigned char> hash(hash_length);
        BCryptHashScope hash_handle;
        PUCHAR key_data = key ? reinterpret_cast<PUCHAR>(const_cast<char*>(key->data())) : nullptr;
        ULONG key_size = key ? static_cast<ULONG>(key->size()) : 0;

        if (BCryptCreateHash(algorithm_handle.handle, &hash_handle.handle, object.data(), object_length, key_data, key_size, 0) != 0 ||
            BCryptHashData(hash_handle.handle, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0) != 0 ||
            BCryptFinishHash(hash_handle.handle, hash.data(), hash_length, 0) != 0) {
            SecureZeroMemory(hash.data(), hash.size());
            throw GatewayError(0, "Failed to hash payload", "crypto_failed");
        }

        return hash;
    }

    static std::string sha256_hex(const std::string& data) {
        auto hash = bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, nullptr);
        SecureBytesScope hash_guard{hash};
        return bytes_to_hex(hash);
    }

    static std::string sha256_hex(
        const std::vector<unsigned char>& data
    ) {
        std::array<unsigned char, crypto_hash_sha256_BYTES> digest{};
        if (crypto_hash_sha256(
                digest.data(),
                data.data(),
                static_cast<unsigned long long>(data.size())
            ) != 0) {
            sodium_memzero(digest.data(), digest.size());
            throw GatewayError(
                0,
                "Failed to hash downloaded file",
                "crypto_failed"
            );
        }
        std::vector<unsigned char> digest_bytes(
            digest.begin(),
            digest.end()
        );
        sodium_memzero(digest.data(), digest.size());
        SecureBytesScope digest_guard{digest_bytes};
        return bytes_to_hex(digest_bytes);
    }

    static std::string hmac_sha256_base64url(const std::string& key, const std::string& data) {
        auto hash = bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, &key);
        SecureBytesScope hash_guard{hash};
        return base64url_encode(hash);
    }

    static std::vector<unsigned char> hmac_sha256_bytes(const std::string& key, const std::string& data) {
        return bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, &key);
    }

    static std::string random_nonce() {
        const auto bytes = random_bytes(32);
        return base64url_encode(bytes);
    }

    static std::vector<unsigned char> random_bytes(size_t size) {
        if (size > std::numeric_limits<ULONG>::max()) {
            throw GatewayError(
                0,
                "Random request exceeds the platform limit",
                "crypto_failed"
            );
        }
        std::vector<unsigned char> bytes(size);
        if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            SecureZeroMemory(bytes.data(), bytes.size());
            throw GatewayError(0, "Failed to generate nonce", "crypto_failed");
        }
        return bytes;
    }

    static std::vector<unsigned char> aes_gcm_encrypt(
        const std::vector<unsigned char>& key,
        const std::vector<unsigned char>& iv,
        const std::string& aad,
        const std::vector<unsigned char>& plaintext,
        std::vector<unsigned char>& tag
    ) {
        return aes_gcm_crypt(true, key, iv, aad, plaintext, tag);
    }

    static std::vector<unsigned char> aes_gcm_decrypt(
        const std::vector<unsigned char>& key,
        const std::vector<unsigned char>& iv,
        const std::string& aad,
        const std::vector<unsigned char>& ciphertext,
        const std::vector<unsigned char>& tag
    ) {
        auto mutable_tag = tag;
        return aes_gcm_crypt(false, key, iv, aad, ciphertext, mutable_tag);
    }

    static std::vector<unsigned char> aes_gcm_crypt(
        bool encrypt,
        const std::vector<unsigned char>& key,
        const std::vector<unsigned char>& iv,
        const std::string& aad,
        const std::vector<unsigned char>& input,
        std::vector<unsigned char>& tag
    ) {
        if (
            key.size() != 32 ||
            iv.size() != 12 ||
            (encrypt
                ? (!tag.empty() && tag.size() != 16)
                : tag.size() != 16) ||
            tag.size() > std::numeric_limits<ULONG>::max() ||
            aad.size() > std::numeric_limits<ULONG>::max() ||
            input.size() > std::numeric_limits<ULONG>::max()
        ) {
            throw GatewayError(
                0,
                "AES-GCM input is invalid or too large",
                "crypto_failed"
            );
        }
        BCryptAlgorithmScope algorithm;
        DWORD object_length = 0;
        DWORD result_size = 0;

        if (BCryptOpenAlgorithmProvider(
                &algorithm.handle,
                BCRYPT_AES_ALGORITHM,
                nullptr,
                0
            ) != 0) {
            throw GatewayError(0, "Failed to open AES provider", "crypto_failed");
        }
        if (BCryptSetProperty(
            algorithm.handle,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
            static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)),
            0
        ) != 0 ||
            BCryptGetProperty(algorithm.handle, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_length), sizeof(object_length), &result_size, 0) != 0 ||
            object_length == 0 ||
            object_length > 1024 * 1024) {
            throw GatewayError(0, "Failed to configure AES-GCM", "crypto_failed");
        }

        std::vector<unsigned char> key_object(object_length);
        SecureBytesScope key_object_guard{key_object};
        BCryptKeyScope key_handle;
        if (BCryptGenerateSymmetricKey(
            algorithm.handle,
            &key_handle.handle,
            key_object.data(),
            object_length,
            const_cast<PUCHAR>(key.data()),
            static_cast<ULONG>(key.size()),
            0
        ) != 0) {
            throw GatewayError(0, "Failed to create AES key", "crypto_failed");
        }

        if (tag.empty()) {
            tag.resize(16);
        }

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
        BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
        auth_info.pbNonce = const_cast<PUCHAR>(iv.data());
        auth_info.cbNonce = static_cast<ULONG>(iv.size());
        auth_info.pbAuthData = reinterpret_cast<PUCHAR>(const_cast<char*>(aad.data()));
        auth_info.cbAuthData = static_cast<ULONG>(aad.size());
        auth_info.pbTag = tag.data();
        auth_info.cbTag = static_cast<ULONG>(tag.size());

        ULONG output_size = encrypt ? 0 : static_cast<ULONG>(input.size());
        if (encrypt) {
            if (BCryptEncrypt(
                key_handle.handle,
                const_cast<PUCHAR>(input.data()),
                static_cast<ULONG>(input.size()),
                &auth_info,
                nullptr,
                0,
                nullptr,
                0,
                &output_size,
                0
            ) != 0) {
                throw GatewayError(0, "Failed to size encrypted payload", "crypto_failed");
            }
        }

        std::vector<unsigned char> output(output_size);
        ULONG written = 0;
        const auto status = encrypt
            ? BCryptEncrypt(
                key_handle.handle,
                const_cast<PUCHAR>(input.data()),
                static_cast<ULONG>(input.size()),
                &auth_info,
                nullptr,
                0,
                output.data(),
                static_cast<ULONG>(output.size()),
                &written,
                0
            )
            : BCryptDecrypt(
                key_handle.handle,
                const_cast<PUCHAR>(input.data()),
                static_cast<ULONG>(input.size()),
                &auth_info,
                nullptr,
                0,
                output.data(),
                static_cast<ULONG>(output.size()),
                &written,
                0
            );

        if (status != 0) {
            SecureZeroMemory(output.data(), output.size());
            throw GatewayError(0, "Failed to process encrypted payload", "crypto_failed");
        }
        output.resize(written);
        return output;
    }
#else
    static std::string sha256_hex(const std::string&) {
        throw GatewayError(0, "sha256 is not implemented for this platform in the bundled SDK", "crypto_failed");
    }

    static std::string sha256_hex(
        const std::vector<unsigned char>&
    ) {
        throw GatewayError(0, "sha256 is not implemented for this platform in the bundled SDK", "crypto_failed");
    }

    static std::string hmac_sha256_base64url(const std::string&, const std::string&) {
        throw GatewayError(0, "hmac is not implemented for this platform in the bundled SDK", "crypto_failed");
    }

    static std::string random_nonce() {
        throw GatewayError(0, "nonce generation is not implemented for this platform in the bundled SDK", "crypto_failed");
    }

    static std::vector<unsigned char> random_bytes(size_t) {
        throw GatewayError(0, "random generation is not implemented for this platform in the bundled SDK", "crypto_failed");
    }

    static std::vector<unsigned char> hmac_sha256_bytes(const std::string&, const std::string&) {
        throw GatewayError(0, "hmac is not implemented for this platform in the bundled SDK", "crypto_failed");
    }

    static std::vector<unsigned char> aes_gcm_encrypt(
        const std::vector<unsigned char>&,
        const std::vector<unsigned char>&,
        const std::string&,
        const std::vector<unsigned char>&,
        std::vector<unsigned char>&
    ) {
        throw GatewayError(0, "AES-GCM encryption is not implemented for this platform in the bundled SDK", "crypto_failed");
    }

    static std::vector<unsigned char> aes_gcm_decrypt(
        const std::vector<unsigned char>&,
        const std::vector<unsigned char>&,
        const std::string&,
        const std::vector<unsigned char>&,
        const std::vector<unsigned char>&
    ) {
        throw GatewayError(0, "AES-GCM decryption is not implemented for this platform in the bundled SDK", "crypto_failed");
    }
#endif

    static void ensure_curl_initialized() {
        static std::once_flag initialization_flag;
        static CURLcode initialization_result = CURLE_FAILED_INIT;
        std::call_once(initialization_flag, []() {
            initialization_result = curl_global_init(CURL_GLOBAL_DEFAULT);
        });
        if (initialization_result != CURLE_OK) {
            throw std::runtime_error("Unable to initialize libcurl");
        }
    }

    static void trim_trailing_slash(std::string& value) {
        while (!value.empty() && value.back() == '/') {
            value.pop_back();
        }
    }

    static bool starts_with(const std::string& value, const std::string& prefix) {
        return value.size() >= prefix.size() && value.compare(0, prefix.size(), prefix) == 0;
    }

    static std::array<std::string, 4> split_compact_token(const std::string& token) {
        std::array<std::string, 4> parts;
        size_t begin = 0;
        for (size_t index = 0; index < parts.size(); ++index) {
            const size_t separator = token.find('.', begin);
            if (index + 1 == parts.size()) {
                if (separator != std::string::npos) {
                    throw GatewayError(0, "Signed server token has too many fields", "server_signature_invalid");
                }
                parts[index] = token.substr(begin);
            } else {
                if (separator == std::string::npos) {
                    throw GatewayError(0, "Signed server token is incomplete", "server_signature_invalid");
                }
                parts[index] = token.substr(begin, separator - begin);
                begin = separator + 1;
            }
            if (parts[index].empty()) {
                throw GatewayError(0, "Signed server token contains an empty field", "server_signature_invalid");
            }
        }
        return parts;
    }

    static bool is_base64url(
        const std::string& value,
        size_t expected_size = 0
    ) {
        if (value.empty() || value.size() % 4 == 1) {
            return false;
        }
        if (!std::all_of(value.begin(), value.end(), [](char ch) {
                return base64url_value(ch) >= 0;
            })) {
            return false;
        }
        try {
            auto decoded = base64url_decode(value);
            std::string canonical = base64url_encode(decoded);
            const bool valid =
                (expected_size == 0 || decoded.size() == expected_size) &&
                canonical == value;
            sodium_memzero(decoded.data(), decoded.size());
            secure_clear(canonical);
            return valid;
        } catch (...) {
            return false;
        }
    }

    static bool is_base64url_32(const std::string& value) {
        return value.size() == 43 && is_base64url(value, 32);
    }

    static bool is_valid_ed25519_public_key(
        const std::string& value
    ) {
        try {
            auto decoded = base64url_decode(value);
            SecureBytesScope decoded_guard{decoded};
            return decoded.size() == crypto_sign_PUBLICKEYBYTES &&
                crypto_core_ed25519_is_valid_point(decoded.data()) == 1;
        } catch (...) {
            return false;
        }
    }

    static bool is_bounded_display_text(
        const std::string& value,
        size_t minimum_characters,
        size_t maximum_characters,
        bool allow_line_breaks
    ) {
        if (value.empty() || value.size() > maximum_characters * 4) {
            return false;
        }
        size_t characters = 0;
        for (size_t index = 0; index < value.size();) {
            const unsigned char byte =
                static_cast<unsigned char>(value[index]);
            if (
                byte < 0x20 &&
                !(allow_line_breaks && (byte == '\t' || byte == '\n' || byte == '\r'))
            ) {
                return false;
            }
            if (byte == 0x7f) {
                return false;
            }
            size_t width = 1;
            unsigned int code_point = 0;
            if ((byte & 0x80) == 0) {
                width = 1;
                code_point = byte;
            } else if (byte >= 0xc2 && byte <= 0xdf) {
                width = 2;
                code_point = byte & 0x1f;
            } else if (byte >= 0xe0 && byte <= 0xef) {
                width = 3;
                code_point = byte & 0x0f;
            } else if (byte >= 0xf0 && byte <= 0xf4) {
                width = 4;
                code_point = byte & 0x07;
            } else {
                return false;
            }
            if (index + width > value.size()) {
                return false;
            }
            for (size_t offset = 1; offset < width; ++offset) {
                const unsigned char continuation =
                    static_cast<unsigned char>(value[index + offset]);
                if ((continuation & 0xc0) != 0x80) {
                    return false;
                }
                code_point =
                    (code_point << 6) |
                    static_cast<unsigned int>(continuation & 0x3f);
            }
            if (
                (width == 2 && code_point < 0x80) ||
                (width == 3 && code_point < 0x800) ||
                (width == 4 && code_point < 0x10000) ||
                (code_point >= 0xd800 && code_point <= 0xdfff) ||
                code_point > 0x10ffff ||
                (code_point >= 0x80 && code_point <= 0x9f) ||
                (code_point >= 0x200b && code_point <= 0x200f) ||
                (
                    !allow_line_breaks &&
                    (code_point == 0x2028 || code_point == 0x2029)
                ) ||
                (code_point >= 0x202a && code_point <= 0x202e) ||
                (code_point >= 0x2066 && code_point <= 0x2069) ||
                code_point == 0xfeff
            ) {
                return false;
            }
            index += width;
            ++characters;
            if (characters > maximum_characters) {
                return false;
            }
        }
        return characters >= minimum_characters;
    }

    static bool valid_user_variable_name(const std::string& value) {
        return value.size() <= 256 &&
            value != "." &&
            value != ".." &&
            value.find('/') == std::string::npos &&
            value.find('\\') == std::string::npos &&
            is_bounded_display_text(value, 1, 64, false);
    }

    static bool valid_user_variable_value(const std::string& value) {
        return value.size() <= 4096 &&
            (
                value.empty() ||
                is_bounded_display_text(value, 1, 4096, true)
            );
    }

    static UserVariable parse_user_variable(const nlohmann::json& item) {
        const std::string name = json_string(item, "name");
        const std::string value = json_string(item, "value");
        if (!has_exact_fields(item, {"name", "value"}) ||
            !valid_user_variable_name(name) ||
            !valid_user_variable_value(value)) {
            throw GatewayError(
                0,
                "User-variable response schema is invalid",
                "user_variable_response_invalid"
            );
        }
        return {name, value};
    }

    static bool is_error_code(const std::string& value) {
        return !value.empty() &&
            value.size() <= 160 &&
            std::all_of(
                value.begin(),
                value.end(),
                [](char character) {
                    return (
                        character >= 'a' &&
                        character <= 'z'
                    ) ||
                        (
                            character >= '0' &&
                            character <= '9'
                        ) ||
                        character == '_';
                }
            );
    }

    static bool is_loader_status_revision(const std::string& value) {
        return value == "default" ||
            (value.size() == 16 && is_base64url(value, 12));
    }

    static bool is_canonical_utc_timestamp(const std::string& value) {
        if (
            value.size() != 24 ||
            value[4] != '-' ||
            value[7] != '-' ||
            value[10] != 'T' ||
            value[13] != ':' ||
            value[16] != ':' ||
            value[19] != '.' ||
            value[23] != 'Z'
        ) {
            return false;
        }
        for (size_t index = 0; index < value.size(); ++index) {
            if (
                index == 4 ||
                index == 7 ||
                index == 10 ||
                index == 13 ||
                index == 16 ||
                index == 19 ||
                index == 23
            ) {
                continue;
            }
            if (value[index] < '0' || value[index] > '9') {
                return false;
            }
        }
        const auto number = [&value](size_t offset, size_t length) {
            int output = 0;
            for (size_t index = 0; index < length; ++index) {
                output = output * 10 + (value[offset + index] - '0');
            }
            return output;
        };
        const int year = number(0, 4);
        const int month = number(5, 2);
        const int day = number(8, 2);
        const int hour = number(11, 2);
        const int minute = number(14, 2);
        const int second = number(17, 2);
        const bool leap_year =
            year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        const std::array<int, 12> days_per_month{
            31,
            leap_year ? 29 : 28,
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        };
        return year >= 1970 &&
            month >= 1 &&
            month <= 12 &&
            day >= 1 &&
            day <= days_per_month[static_cast<size_t>(month - 1)] &&
            hour >= 0 &&
            hour <= 23 &&
            minute >= 0 &&
            minute <= 59 &&
            second >= 0 &&
            second <= 59;
    }

    static bool is_safe_hex(const std::string& value, size_t length) {
        return value.size() == length &&
            std::all_of(value.begin(), value.end(), [](char ch) {
                return (ch >= '0' && ch <= '9') ||
                    (ch >= 'a' && ch <= 'f');
            });
    }

    static bool is_artifact_id(const std::string& value) {
        return value.size() >= 1 &&
            value.size() <= 128 &&
            std::all_of(value.begin(), value.end(), [](unsigned char ch) {
                return std::isalnum(ch) ||
                    ch == '.' ||
                    ch == '_' ||
                    ch == '-';
            });
    }

    static bool valid_membership_payload(
        const nlohmann::json& membership
    ) {
        const auto active = membership.find("is_active");
        const auto lifetime = membership.find("is_lifetime");
        const auto active_until = membership.find("active_until");
        const auto remaining = membership.find("remaining_seconds");
        if (active == membership.end() ||
            lifetime == membership.end() ||
            active_until == membership.end() ||
            !active->is_boolean() ||
            !lifetime->is_boolean() ||
            !active->get<bool>()) {
            return false;
        }
        if (lifetime->get<bool>()) {
            return active_until->is_null() &&
                (remaining == membership.end() || remaining->is_null());
        }
        if (!active_until->is_string() ||
            !is_canonical_utc_timestamp(
                active_until->get<std::string>()
            )) {
            return false;
        }
        if (remaining == membership.end()) {
            return true;
        }
        if (remaining->is_number_unsigned()) {
            return remaining->get<unsigned long long>() <=
                static_cast<unsigned long long>(
                    std::numeric_limits<long long>::max()
                );
        }
        return remaining->is_number_integer() &&
            remaining->get<long long>() >= 0;
    }

    static bool has_supported_membership_fields(
        const nlohmann::json& membership
    ) {
        return has_exact_fields(membership, {
                "is_active",
                "is_lifetime",
                "active_until",
                "remaining_seconds",
            }) ||
            has_exact_fields(membership, {
                "is_active",
                "is_lifetime",
                "active_until",
            });
    }

    static long long membership_remaining_seconds(
        const nlohmann::json& membership
    ) {
        const auto remaining = membership.find("remaining_seconds");
        if (remaining == membership.end() || remaining->is_null()) {
            return -1;
        }
        if (remaining->is_number_unsigned()) {
            const auto value = remaining->get<unsigned long long>();
            return value <= static_cast<unsigned long long>(
                std::numeric_limits<long long>::max()
            )
                ? static_cast<long long>(value)
                : -1;
        }
        return remaining->is_number_integer()
            ? remaining->get<long long>()
            : -1;
    }

    static std::string json_string(
        const nlohmann::json& object,
        const char* key,
        const std::string& fallback = ""
    ) {
        if (!object.is_object()) {
            return fallback;
        }
        const auto iterator = object.find(key);
        return iterator != object.end() && iterator->is_string()
            ? iterator->get<std::string>()
            : fallback;
    }

    static bool json_bool(
        const nlohmann::json& object,
        const char* key,
        bool fallback = false
    ) {
        if (!object.is_object()) {
            return fallback;
        }
        const auto iterator = object.find(key);
        return iterator != object.end() && iterator->is_boolean()
            ? iterator->get<bool>()
            : fallback;
    }

    static long long json_int64(
        const nlohmann::json& object,
        const char* key,
        long long fallback = 0
    ) {
        if (!object.is_object()) {
            return fallback;
        }
        const auto iterator = object.find(key);
        if (iterator == object.end()) {
            return fallback;
        }
        if (iterator->is_number_unsigned()) {
            const auto value = iterator->get<unsigned long long>();
            return value <=
                    static_cast<unsigned long long>(
                        std::numeric_limits<long long>::max()
                    )
                ? static_cast<long long>(value)
                : fallback;
        }
        if (iterator->is_number_integer()) {
            return iterator->get<long long>();
        }
        return fallback;
    }

    static nlohmann::json json_object(
        const nlohmann::json& object,
        const char* key
    ) {
        if (!object.is_object()) {
            return nlohmann::json::object();
        }
        const auto iterator = object.find(key);
        return iterator != object.end() && iterator->is_object()
            ? *iterator
            : nlohmann::json::object();
    }

    static bool is_safe_identifier(
        const std::string& value,
        size_t minimum,
        size_t maximum
    ) {
        return value.size() >= minimum &&
            value.size() <= maximum &&
            std::all_of(value.begin(), value.end(), [](unsigned char ch) {
                return std::isalnum(ch) || ch == '_' || ch == '-';
            });
    }

    static bool is_rageauth_user_id(const std::string& value) {
        return value.size() >= 1 &&
            value.size() <= 128 &&
            std::all_of(
                value.begin(),
                value.end(),
                [](unsigned char ch) {
                    return std::isalnum(ch) ||
                        ch == '.' ||
                        ch == '_' ||
                        ch == ':' ||
                        ch == '-';
                }
            );
    }

    static bool is_loader_version(const std::string& value) {
        return value.size() >= 1 &&
            value.size() <= 32 &&
            std::all_of(value.begin(), value.end(), [](unsigned char ch) {
                return std::isalnum(ch) ||
                    ch == '.' ||
                    ch == '_' ||
                    ch == '-';
            });
    }

    static bool is_uuid(const std::string& value) {
        if (value.size() != 36) {
            return false;
        }
        for (size_t index = 0; index < value.size(); ++index) {
            if (index == 8 || index == 13 || index == 18 || index == 23) {
                if (value[index] != '-') {
                    return false;
                }
                continue;
            }
            if (!std::isxdigit(static_cast<unsigned char>(value[index]))) {
                return false;
            }
        }
        return true;
    }

    static bool is_canonical_uuid(const std::string& value) {
        if (!is_uuid(value)) {
            return false;
        }
        for (const char ch : value) {
            if (ch >= 'A' && ch <= 'F') {
                return false;
            }
        }
        return
            value[14] >= '1' && value[14] <= '5' &&
            (value[19] == '8' || value[19] == '9' ||
             value[19] == 'a' || value[19] == 'b');
    }

    static bool is_versioned_digest(
        const std::string& value,
        const std::string& prefix
    ) {
        if (!starts_with(value, prefix) || value.size() != prefix.size() + 64) {
            return false;
        }
        return std::all_of(
            value.begin() + static_cast<std::ptrdiff_t>(prefix.size()),
            value.end(),
            [](char ch) {
                return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
            }
        );
    }

    static bool is_https_url(const std::string& value) {
        return starts_with(value, "https://");
    }

    static bool is_local_http_url(const std::string& value) {
        if (!starts_with(value, "http://")) {
            return false;
        }
        const std::string authority = url_authority(value);
        return authority == "127.0.0.1" ||
            authority == "[::1]" ||
            starts_with_valid_port(authority, "127.0.0.1:") ||
            starts_with_valid_port(authority, "[::1]:");
    }

    static bool is_ip_literal_gateway_url(const std::string& value) {
        const std::string authority = url_authority(value);
        if (authority.empty()) {
            return false;
        }
        if (authority.front() == '[') {
            return true;
        }
        const size_t colon = authority.rfind(':');
        const std::string host = colon == std::string::npos
            ? authority
            : authority.substr(0, colon);
        return is_valid_ipv4_literal(host);
    }

    static bool is_valid_trusted_ca_pem(const std::string& value) {
        if (value.empty()) {
            return true;
        }
        if (value.size() > 65536 ||
            value.find('\0') != std::string::npos ||
            !starts_with(value, "-----BEGIN CERTIFICATE-----") ||
            value.find("-----END CERTIFICATE-----") == std::string::npos) {
            return false;
        }
        return std::all_of(
            value.begin(),
            value.end(),
            [](unsigned char ch) {
                return ch == '\n' || ch == '\r' || ch == '\t' ||
                    (ch >= 0x20 && ch <= 0x7e);
            }
        );
    }

    static bool is_valid_gateway_url(const std::string& value) {
        if (value.size() < 12 ||
            value.size() > 2048 ||
            value.find('?') != std::string::npos ||
            value.find('#') != std::string::npos ||
            value.find('@') != std::string::npos ||
            value.find('\\') != std::string::npos ||
            value.find("/../") != std::string::npos ||
            value.find("/./") != std::string::npos ||
            std::any_of(value.begin(), value.end(), [](unsigned char ch) {
                return ch <= 0x20 || ch == 0x7f;
            })) {
            return false;
        }
        if (!starts_with(value, "https://") &&
            !starts_with(value, "http://")) {
            return false;
        }

        CURLU* parsed = curl_url();
        if (parsed == nullptr) {
            return false;
        }
        const CURLUcode parse_result = curl_url_set(
            parsed,
            CURLUPART_URL,
            value.c_str(),
            CURLU_DISALLOW_USER | CURLU_PATH_AS_IS
        );
        curl_url_cleanup(parsed);
        if (parse_result != CURLUE_OK) {
            return false;
        }

        const std::string authority = url_authority(value);
        if (authority.empty()) {
            return false;
        }
        if (authority.front() == '[') {
            const size_t closing = authority.find(']');
            if (closing == std::string::npos ||
                closing == 1 ||
                authority.find('[', 1) != std::string::npos ||
                authority.find(']', closing + 1) != std::string::npos ||
                !std::all_of(
                    authority.begin() + 1,
                    authority.begin() + static_cast<std::ptrdiff_t>(closing),
                    [](unsigned char ch) {
                        return std::isxdigit(ch) || ch == ':' || ch == '.';
                    }
                )) {
                return false;
            }
            if (closing + 1 != authority.size() &&
                !(closing + 2 < authority.size() &&
                  authority[closing + 1] == ':' &&
                  is_valid_port(authority.substr(closing + 2)))) {
                return false;
            }
        } else {
            const size_t colon = authority.rfind(':');
            if (colon != std::string::npos &&
                authority.find(':') != colon) {
                return false;
            }
            const std::string host = colon == std::string::npos
                ? authority
                : authority.substr(0, colon);
            if (!is_valid_hostname(host) ||
                (colon != std::string::npos &&
                 !is_valid_port(authority.substr(colon + 1)))) {
                return false;
            }
        }

        const size_t authority_begin = value.find("://") + 3;
        const size_t path_begin = value.find('/', authority_begin);
        if (path_begin != std::string::npos &&
            !is_valid_url_path(value.substr(path_begin), 1024)) {
            return false;
        }
        return true;
    }

    static std::string url_authority(const std::string& value) {
        const size_t scheme = value.find("://");
        if (scheme == std::string::npos) {
            return "";
        }
        const size_t begin = scheme + 3;
        const size_t end = value.find('/', begin);
        return value.substr(
            begin,
            end == std::string::npos ? std::string::npos : end - begin
        );
    }

    static bool is_valid_port(const std::string& value) {
        if (value.empty() ||
            value.size() > 5 ||
            !std::all_of(value.begin(), value.end(), [](unsigned char ch) {
                return std::isdigit(ch);
            })) {
            return false;
        }
        try {
            const unsigned long port = std::stoul(value);
            return port >= 1 && port <= 65535;
        } catch (...) {
            return false;
        }
    }

    static bool starts_with_valid_port(
        const std::string& authority,
        const std::string& prefix
    ) {
        return starts_with(authority, prefix) &&
            is_valid_port(authority.substr(prefix.size()));
    }

    static bool is_valid_ipv4_literal(const std::string& value) {
        size_t begin = 0;
        size_t component_count = 0;
        while (begin <= value.size()) {
            const size_t end = value.find('.', begin);
            const std::string component = value.substr(
                begin,
                end == std::string::npos ? std::string::npos : end - begin
            );
            if (component.empty() ||
                component.size() > 3 ||
                (component.size() > 1 && component.front() == '0') ||
                !std::all_of(
                    component.begin(),
                    component.end(),
                    [](unsigned char ch) {
                        return std::isdigit(ch);
                    }
                )) {
                return false;
            }
            try {
                if (std::stoul(component) > 255) {
                    return false;
                }
            } catch (...) {
                return false;
            }
            ++component_count;
            if (end == std::string::npos) {
                break;
            }
            begin = end + 1;
        }
        return component_count == 4;
    }

    static bool is_valid_hostname(const std::string& value) {
        if (value.empty() ||
            value.size() > 253 ||
            value.front() == '.' ||
            value.back() == '.') {
            return false;
        }
        const bool numeric_candidate = std::all_of(
            value.begin(),
            value.end(),
            [](unsigned char ch) {
                return std::isdigit(ch) || ch == '.';
            }
        );
        if (numeric_candidate) {
            return is_valid_ipv4_literal(value);
        }

        size_t begin = 0;
        while (begin <= value.size()) {
            const size_t end = value.find('.', begin);
            const std::string label = value.substr(
                begin,
                end == std::string::npos ? std::string::npos : end - begin
            );
            if (label.empty() ||
                label.size() > 63 ||
                !std::isalnum(static_cast<unsigned char>(label.front())) ||
                !std::isalnum(static_cast<unsigned char>(label.back())) ||
                !std::all_of(
                    label.begin(),
                    label.end(),
                    [](unsigned char ch) {
                        return std::isalnum(ch) || ch == '-';
                    }
                )) {
                return false;
            }
            if (end == std::string::npos) {
                break;
            }
            begin = end + 1;
        }
        return true;
    }

    static bool is_valid_url_path(
        const std::string& value,
        size_t maximum_size
    ) {
        if (value.empty() ||
            value.size() > maximum_size ||
            value.front() != '/' ||
            value.back() == '/') {
            return false;
        }
        size_t begin = 1;
        while (begin <= value.size()) {
            const size_t end = value.find('/', begin);
            const std::string segment = value.substr(
                begin,
                end == std::string::npos ? std::string::npos : end - begin
            );
            if (segment.empty() ||
                segment == "." ||
                segment == ".." ||
                !std::all_of(
                    segment.begin(),
                    segment.end(),
                    [](unsigned char ch) {
                        return std::isalnum(ch) ||
                            ch == '-' ||
                            ch == '_' ||
                            ch == '.' ||
                            ch == '~';
                    }
                )) {
                return false;
            }
            if (end == std::string::npos) {
                break;
            }
            begin = end + 1;
        }
        return true;
    }

    static bool is_valid_request_path(const std::string& value) {
        return is_valid_url_path(value, 256);
    }

    static bool is_valid_spki_pinset(const std::string& value) {
        if (value.empty() || value.size() > 200) {
            return false;
        }
        size_t begin = 0;
        size_t count = 0;
        while (begin <= value.size()) {
            const size_t end = value.find(';', begin);
            std::string pin = value.substr(
                begin,
                end == std::string::npos ? std::string::npos : end - begin
            );
            if (starts_with(pin, "sha256//")) {
                pin.erase(0, 8);
            }
            if (pin.size() != 44 ||
                pin.back() != '=' ||
                standard_base64_value(pin[42]) < 0 ||
                standard_base64_value(pin[42]) % 4 != 0 ||
                !std::all_of(pin.begin(), pin.end() - 1, [](unsigned char ch) {
                    return std::isalnum(ch) || ch == '+' || ch == '/';
                })) {
                return false;
            }
            count += 1;
            if (count > 2 || end == std::string::npos) {
                break;
            }
            begin = end + 1;
        }
        return count >= 1 && count <= 2;
    }

    static int standard_base64_value(char ch) {
        if (ch >= 'A' && ch <= 'Z') {
            return ch - 'A';
        }
        if (ch >= 'a' && ch <= 'z') {
            return ch - 'a' + 26;
        }
        if (ch >= '0' && ch <= '9') {
            return ch - '0' + 52;
        }
        if (ch == '+') {
            return 62;
        }
        if (ch == '/') {
            return 63;
        }
        return -1;
    }

    static std::string normalize_spki_pinset(const std::string& value) {
        std::string output;
        size_t begin = 0;
        while (begin <= value.size()) {
            const size_t end = value.find(';', begin);
            const std::string pin = value.substr(
                begin,
                end == std::string::npos ? std::string::npos : end - begin
            );
            if (!output.empty()) {
                output.push_back(';');
            }
            output += starts_with(pin, "sha256//")
                ? pin
                : "sha256//" + pin;
            if (end == std::string::npos) {
                break;
            }
            begin = end + 1;
        }
        return output;
    }

    static bool is_json_content_type(const std::string& value) {
        std::string lowered = value;
        std::transform(
            lowered.begin(),
            lowered.end(),
            lowered.begin(),
            [](unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            }
        );
        const std::string expected = "application/json";
        return lowered == expected ||
            (starts_with(lowered, expected) &&
                lowered.size() > expected.size() &&
                lowered[expected.size()] == ';');
    }

    static void validate_hardware_ids(const HardwareIds& hardware) {
        if (!is_versioned_digest(hardware.hardware_id, "hw2_")) {
            throw std::invalid_argument("hardware_id must be a device-v2 machine digest");
        }
        if (!is_versioned_digest(hardware.gpu_hardware_id, "gpu2_")) {
            throw std::invalid_argument("gpu_hardware_id must be a device-v2 GPU digest");
        }
        if (!is_versioned_digest(hardware.device_snapshot_digest, "dev2_")) {
            throw std::invalid_argument("device_snapshot_digest must be a device-v2 snapshot digest");
        }
        if (
            hardware.legacy_hardware_id.empty() !=
            hardware.legacy_gpu_hardware_id.empty()
        ) {
            throw std::invalid_argument(
                "legacy V1 hardware identifiers must be supplied together"
            );
        }
        if (
            !hardware.legacy_hardware_id.empty() &&
            (!is_versioned_digest(hardware.legacy_hardware_id, "hw_") ||
                !is_versioned_digest(
                    hardware.legacy_gpu_hardware_id,
                    "gpu_"
                ))
        ) {
            throw std::invalid_argument(
                "legacy V1 hardware identifiers are invalid"
            );
        }
        if (hardware.components.size() < 2 || hardware.components.size() > 32) {
            throw std::invalid_argument("device fingerprint must contain between 2 and 32 components");
        }
        bool has_machine_anchor = false;
        bool has_gpu_anchor = false;
        bool has_device_key_anchor = false;
        for (const auto& component : hardware.components) {
            if (!is_safe_identifier(component.kind, 1, 48) ||
                component.digest.size() != 64 ||
                !std::all_of(component.digest.begin(), component.digest.end(), [](char ch) {
                    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                }) ||
                component.stability < 0 ||
                component.stability > 100) {
                throw std::invalid_argument("device fingerprint contains an invalid component");
            }
            has_machine_anchor = has_machine_anchor ||
                component.kind == "device_key_anchor" ||
                component.kind == "smbios_system_uuid" ||
                component.kind == "baseboard_serial" ||
                component.kind == "system_serial" ||
                component.kind == "machine_guid";
            has_gpu_anchor = has_gpu_anchor ||
                component.kind == "gpu_vendor_uuid" ||
                component.kind == "gpu_container_id" ||
                component.kind == "gpu_instance" ||
                component.kind == "gpu_hardware";
            has_device_key_anchor = has_device_key_anchor ||
                component.kind == "device_key_anchor";
        }
        if (!has_machine_anchor || !has_gpu_anchor || !has_device_key_anchor) {
            throw std::invalid_argument("device fingerprint is missing a machine or GPU anchor");
        }
        try {
            const auto expected =
                rageauth_device_fingerprint::derive_from_components(
                    hardware.components
                );
            if (expected.machine_id != hardware.hardware_id ||
                expected.gpu_id != hardware.gpu_hardware_id ||
                expected.snapshot_digest != hardware.device_snapshot_digest) {
                throw std::invalid_argument(
                    "device fingerprint identifiers do not match their components"
                );
            }
        } catch (const std::invalid_argument&) {
            throw;
        } catch (const std::exception&) {
            throw std::invalid_argument("device fingerprint is invalid");
        }
    }

    static void validate_device_key_anchor(
        const HardwareIds& hardware,
        const std::string& device_key_id
    ) {
        const std::string expected =
            rageauth_device_fingerprint::device_key_anchor_digest(
                device_key_id
            );
        size_t matches = 0;
        for (const auto& component : hardware.components) {
            if (component.kind != "device_key_anchor") {
                continue;
            }
            if (
                component.stability != 100 ||
                !constant_time_equal(component.digest, expected)
            ) {
                throw std::invalid_argument(
                    "device fingerprint is not bound to the persisted device key"
                );
            }
            ++matches;
        }
        if (matches != 1) {
            throw std::invalid_argument(
                "device fingerprint requires exactly one device-key anchor"
            );
        }
    }

    static void secure_clear(std::string& value) noexcept {
        if (!value.empty()) {
#ifdef _WIN32
            SecureZeroMemory(value.data(), value.size());
#else
            volatile char* bytes = value.data();
            for (size_t index = 0; index < value.size(); ++index) {
                bytes[index] = 0;
            }
#endif
        }
        value.clear();
    }

    static void secure_clear_json(nlohmann::json& value) noexcept {
        try {
            if (value.is_string()) {
                auto& text = value.get_ref<std::string&>();
                secure_clear(text);
            } else if (value.is_array()) {
                for (auto& item : value) {
                    secure_clear_json(item);
                }
            } else if (value.is_object()) {
                for (auto& item : value.items()) {
                    secure_clear_json(item.value());
                }
            }
            value.clear();
        } catch (...) {
            value = nullptr;
        }
    }

    static void clear_json_string(
        nlohmann::json& object,
        const char* key
    ) noexcept {
        try {
            if (object.is_object() &&
                object.contains(key) &&
                object[key].is_string()) {
                auto& value = object[key].get_ref<std::string&>();
                secure_clear(value);
                object.erase(key);
            }
        } catch (...) {
            // Best-effort cleanup must not mask the original failure.
        }
    }

    static void reject_artifact_sink_reentry() {
        if (artifact_sink_active_) {
            throw GatewayError(
                0,
                "Artifact sink callbacks must not call the RageAuth client",
                "artifact_sink_reentry"
            );
        }
    }

    void clear_session_secrets() noexcept {
        secure_clear(session_);
        secure_clear(proof_key_);
        secure_clear(session_binding_);
        device_key_id_.clear();
        session_expires_at_unix_ = 0;
    }

    Config config_;
    mutable std::recursive_mutex client_lifecycle_mutex_;
    mutable std::recursive_mutex session_mutex_;
    std::mutex heartbeat_lifecycle_mutex_;
    std::mutex heartbeat_mutex_;
    mutable std::mutex maintenance_restart_mutex_;
    std::condition_variable heartbeat_cv_;
    std::thread heartbeat_thread_;
    bool heartbeat_stop_requested_ = true;
    std::string session_;
    std::string proof_key_;
    std::string device_key_id_;
    std::string session_binding_;
    long long session_expires_at_unix_ = 0;
    MaintenanceRestartCommand pending_maintenance_restart_;
    inline static thread_local bool artifact_sink_active_ = false;
};

}  // namespace rageauth_loader_gateway_v2
