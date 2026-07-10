#pragma once

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace rageauth_loader_gateway {

struct HardwareIds {
    std::string hardware_id;
    std::string gpu_hardware_id;
};

struct Config {
    std::string gateway_url;
    std::string loader_version;
    std::string pinned_public_key_sha256;
    long timeout_seconds = 15;
    std::string loader_manifest_signing_key;
    long session_rotation_window_seconds = 60;
    bool require_tls_public_key_pin = false;
    bool allow_insecure_http = false;
    bool auto_rotate_session = true;
    size_t max_response_bytes = 256 * 1024;
    bool auto_presence_heartbeat = true;
    long presence_heartbeat_seconds = 20;
    bool require_encrypted_responses = true;
};

struct LoginResult {
    bool success = false;
    int expires_in = 0;
    std::string expires_at;
};

struct MembershipInfo {
    bool is_active = false;
    bool is_lifetime = false;
    std::string active_until;
    long long remaining_seconds = -1;
};

struct SessionStatus {
    bool success = false;
    std::string user_id;
    std::string expires_at;
    MembershipInfo membership;
};

struct PresenceStatus {
    bool success = false;
    std::string presence_status;
    std::string server_time;
    long next_heartbeat_seconds = 20;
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

class GatewayError : public std::runtime_error {
public:
    GatewayError(
        long status_code,
        std::string message,
        std::string code = "gateway_error",
        std::string title = "",
        std::string server_message = ""
    )
        : std::runtime_error(std::move(message)),
          status_code_(status_code),
          code_(std::move(code)),
          title_(std::move(title)),
          server_message_(std::move(server_message)) {}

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

private:
    long status_code_;
    std::string code_;
    std::string title_;
    std::string server_message_;
};

class Client {
public:
    explicit Client(Config config) : config_(std::move(config)) {
        trim_trailing_slash(config_.gateway_url);
        if (config_.gateway_url.empty()) {
            throw std::invalid_argument("gateway_url is required");
        }
        if (config_.loader_version.empty()) {
            throw std::invalid_argument("loader_version is required");
        }
        if (!config_.allow_insecure_http && !is_https_url(config_.gateway_url) && !is_local_http_url(config_.gateway_url)) {
            throw std::invalid_argument("gateway_url must use HTTPS outside local development");
        }
        if (config_.require_tls_public_key_pin && config_.pinned_public_key_sha256.empty()) {
            throw std::invalid_argument("pinned_public_key_sha256 is required when require_tls_public_key_pin is true");
        }
        if (config_.max_response_bytes < 4096 || config_.max_response_bytes > 4 * 1024 * 1024) {
            throw std::invalid_argument("max_response_bytes must be between 4096 and 4194304");
        }
        if (config_.presence_heartbeat_seconds < 10 || config_.presence_heartbeat_seconds > 60) {
            throw std::invalid_argument("presence_heartbeat_seconds must be between 10 and 60");
        }
    }

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;
    Client(Client&&) = delete;
    Client& operator=(Client&&) = delete;

    ~Client() {
        stop_presence_heartbeat();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        clear_session_secrets();
    }

    LoginResult login(const std::string& license, const HardwareIds& hardware) {
        validate_hardware_ids(hardware);
        if (license.size() < 3 || license.size() > 256) {
            throw std::invalid_argument("license must be between 3 and 256 characters");
        }
        stop_presence_heartbeat();
        LoginResult result;
        {
            std::lock_guard<std::recursive_mutex> lock(session_mutex_);
            clear_session_secrets();
            enforce_loader_online();

            nlohmann::json body = {
                {"license", license},
                {"hardware_id", hardware.hardware_id},
                {"gpu_hardware_id", hardware.gpu_hardware_id},
                {"loader_version", config_.loader_version},
            };

            const auto response = post_json("/auth/login", body, "");
            const std::string replacement_session = response.body.value("session", "");
            const std::string replacement_proof_key = response.body.value("proof_key", "");
            if (replacement_session.empty() || replacement_proof_key.empty()) {
                throw GatewayError(0, "Gateway returned an incomplete session", "invalid_gateway_session");
            }
            session_ = replacement_session;
            proof_key_ = replacement_proof_key;
            session_expires_at_unix_ = current_unix_seconds() + response.body.value("expires_in", 0);

            result = LoginResult{
                response.body.value("success", false),
                response.body.value("expires_in", 0),
                response.body.value("expires_at", ""),
            };
        }
        try {
            start_presence_heartbeat(hardware);
        } catch (...) {
            std::lock_guard<std::recursive_mutex> lock(session_mutex_);
            clear_session_secrets();
            throw;
        }
        return result;
    }

    LoaderStatus check_loader_status() const {
        const auto response = post_json("/loader/status", nlohmann::json::object(), "");
        LoaderStatus status{
            response.body.value("success", false),
            response.body.value("status", ""),
            response.body.value("title", ""),
            response.body.value("message", ""),
            response.body.value("revision", ""),
            response.body.value("updated_at", ""),
            response.body.value("manifest_signature", ""),
        };
        verify_loader_status_signature(status);
        return status;
    }

    SessionStatus check_session(const HardwareIds& hardware) {
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        const auto response = post_json("/auth/session", device_body(hardware), session_);
        const auto membership = response.body.value("membership", nlohmann::json::object());
        return SessionStatus{
            response.body.value("success", false),
            response.body.value("user_id", ""),
            response.body.value("expires_at", ""),
            MembershipInfo{
                membership.value("is_active", false),
                membership.value("is_lifetime", false),
                membership.value("active_until", ""),
                membership.value("remaining_seconds", -1LL),
            },
        };
    }

    nlohmann::json protected_action(const HardwareIds& hardware) {
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        return post_json("/protected/action", device_body(hardware), session_).body;
    }

    LoginResult rotate_session(const HardwareIds& hardware) {
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        validate_hardware_ids(hardware);
        require_session();
        const auto response = post_json("/auth/rotate", device_body(hardware), session_);
        const std::string replacement_session = response.body.value("session", "");
        const std::string replacement_proof_key = response.body.value("proof_key", "");
        if (replacement_session.empty() || replacement_proof_key.empty()) {
            throw GatewayError(0, "Gateway returned an incomplete rotated session", "invalid_gateway_session");
        }
        clear_session_secrets();
        session_ = replacement_session;
        proof_key_ = replacement_proof_key;
        session_expires_at_unix_ = current_unix_seconds() + response.body.value("expires_in", 0);
        return LoginResult{
            response.body.value("success", false),
            response.body.value("expires_in", 0),
            response.body.value("expires_at", ""),
        };
    }

    PresenceStatus heartbeat(const HardwareIds& hardware) {
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        require_session();
        rotate_if_needed(hardware);
        const auto response = post_json(
            "/presence/heartbeat",
            device_body(hardware),
            session_
        );
        return PresenceStatus{
            response.body.value("success", false),
            response.body.value("presence_status", ""),
            response.body.value("server_time", ""),
            response.body.value(
                "next_heartbeat_seconds",
                config_.presence_heartbeat_seconds
            ),
        };
    }

    void logout(const HardwareIds& hardware) {
        stop_presence_heartbeat();
        std::lock_guard<std::recursive_mutex> lock(session_mutex_);
        if (session_.empty()) {
            return;
        }
        try {
            post_json("/auth/logout", device_body(hardware), session_);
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
    };

    struct ResponseBuffer {
        std::string body;
        size_t max_bytes = 0;
        bool exceeded = false;
    };

    void start_presence_heartbeat(const HardwareIds& hardware) {
        if (!config_.auto_presence_heartbeat) {
            return;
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
        {
            std::lock_guard<std::mutex> lock(heartbeat_mutex_);
            heartbeat_stop_requested_ = true;
        }
        heartbeat_cv_.notify_all();
        if (!heartbeat_thread_.joinable()) {
            return;
        }
        try {
            if (heartbeat_thread_.get_id() == std::this_thread::get_id()) {
                heartbeat_thread_.detach();
            } else {
                heartbeat_thread_.join();
            }
        } catch (...) {
            // Destruction and logout must still zero local credentials.
        }
    }

    static bool is_permanent_presence_failure(const GatewayError& error) {
        return error.status_code() == 401 ||
            error.status_code() == 403 ||
            error.status_code() == 423;
    }

    static size_t write_callback(void* contents, size_t size, size_t nmemb, void* userp) {
        auto* output = static_cast<ResponseBuffer*>(userp);
        const size_t bytes = size * nmemb;
        if (bytes > output->max_bytes || output->body.size() > output->max_bytes - bytes) {
            output->exceeded = true;
            return 0;
        }
        output->body.append(static_cast<char*>(contents), bytes);
        return bytes;
    }

    HttpResponse post_json(
        const std::string& path,
        const nlohmann::json& body,
        const std::string& bearer_token
    ) const {
        CURL* curl = curl_easy_init();
        if (!curl) {
            throw GatewayError(0, "Failed to initialize HTTP client", "http_client_init_failed");
        }

        ResponseBuffer response_buffer{"", config_.max_response_bytes, false};
        std::string payload = body.dump();
        if (!bearer_token.empty()) {
            payload = encrypt_session_payload(path, payload, bearer_token, "request").dump();
        }
        struct curl_slist* headers = nullptr;
        headers = curl_slist_append(headers, "Accept: application/json");
        headers = curl_slist_append(headers, "Content-Type: application/json");
        if (!bearer_token.empty()) {
            const std::string authorization = "Authorization: Bearer " + bearer_token;
            headers = curl_slist_append(headers, authorization.c_str());
            headers = curl_slist_append(headers, "x-session-payload: encrypted-v1");
            for (const auto& header : proof_headers(path, payload, bearer_token)) {
                headers = curl_slist_append(headers, header.c_str());
            }
        }

        const std::string url = config_.gateway_url + path;
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(payload.size()));
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_buffer);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, config_.timeout_seconds);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "RageAuthLoaderGateway/1.0");

        if (!config_.pinned_public_key_sha256.empty()) {
            const std::string pin = starts_with(config_.pinned_public_key_sha256, "sha256//")
                ? config_.pinned_public_key_sha256
                : "sha256//" + config_.pinned_public_key_sha256;
            curl_easy_setopt(curl, CURLOPT_PINNEDPUBLICKEY, pin.c_str());
        }

        const CURLcode result = curl_easy_perform(curl);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (response_buffer.exceeded) {
            throw GatewayError(status, "Gateway response exceeded the configured limit", "response_too_large");
        }
        if (result == CURLE_SSL_PINNEDPUBKEYNOTMATCH) {
            throw GatewayError(0, "Gateway TLS public key did not match the configured pin", "tls_pin_mismatch");
        }
        if (result != CURLE_OK) {
            throw GatewayError(status, "Network request failed", "network_error");
        }

        nlohmann::json parsed = nlohmann::json::object();
        if (!response_buffer.body.empty()) {
            try {
                parsed = nlohmann::json::parse(response_buffer.body);
            } catch (...) {
                throw GatewayError(status, "Gateway returned invalid JSON", "invalid_gateway_json");
            }
        }

        if (!bearer_token.empty()) {
            if (is_encrypted_envelope(parsed)) {
                parsed = decrypt_session_payload(path, parsed, bearer_token, "response");
            } else if (config_.require_encrypted_responses && status >= 200 && status < 300) {
                throw GatewayError(
                    status,
                    "Gateway returned an unencrypted authenticated response",
                    "session_payload_missing"
                );
            }
        }

        if (status < 200 || status >= 300) {
            const std::string code = parsed.value("code", "gateway_rejected");
            const std::string message = parsed.value("message", parsed.value("error", "Gateway rejected the request"));
            throw GatewayError(
                status,
                message,
                code,
                parsed.value("title", ""),
                parsed.value("message", "")
            );
        }

        return HttpResponse{status, parsed};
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
        if (config_.loader_manifest_signing_key.empty()) {
            return;
        }
        if (status.manifest_signature.empty()) {
            throw GatewayError(0, "Loader manifest signature is missing", "loader_manifest_signature_missing");
        }
        const std::string expected =
            "v1,hmac-sha256," + hmac_sha256_base64url(config_.loader_manifest_signing_key, canonical_loader_manifest(status));
        if (!constant_time_equal(status.manifest_signature, expected)) {
            throw GatewayError(0, "Loader manifest signature is invalid", "loader_manifest_signature_invalid");
        }
    }

    static std::string canonical_loader_manifest(const LoaderStatus& status) {
        return std::string("rageauth.loader.manifest.v1") + "\n" +
            status.status + "\n" +
            status.title + "\n" +
            status.message + "\n" +
            status.revision + "\n" +
            status.updated_at;
    }

    std::vector<std::string> proof_headers(
        const std::string& path,
        const std::string& payload,
        const std::string& bearer_token
    ) const {
        if (proof_key_.empty()) {
            throw GatewayError(401, "No active gateway session proof key", "session_signature_missing");
        }

        const auto timestamp = std::to_string(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count());
        const std::string nonce = random_nonce();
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
        std::vector<unsigned char> output;
        int accumulator = 0;
        int bits = -8;
        for (char ch : input) {
            int value = base64url_value(ch);
            if (value < 0) {
                throw GatewayError(0, "Invalid base64url value", "crypto_failed");
            }
            accumulator = (accumulator << 6) | value;
            bits += 6;
            if (bits >= 0) {
                output.push_back(static_cast<unsigned char>((accumulator >> bits) & 0xFF));
                bits -= 8;
            }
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

    static bool is_encrypted_envelope(const nlohmann::json& value) {
        return value.value("enc", "") == "v1" &&
            value.value("alg", "") == "aes-256-gcm" &&
            !value.value("iv", "").empty() &&
            !value.value("ciphertext", "").empty() &&
            !value.value("tag", "").empty();
    }

    nlohmann::json encrypt_session_payload(
        const std::string& path,
        const std::string& plaintext,
        const std::string& bearer_token,
        const std::string& direction
    ) const {
        const auto key = derive_envelope_key(bearer_token, "rageauth-loader-gateway/request/v1");
        const auto iv = random_bytes(12);
        std::vector<unsigned char> tag;
        const auto ciphertext = aes_gcm_encrypt(
            key,
            iv,
            envelope_aad(direction, path, bearer_token),
            std::vector<unsigned char>(plaintext.begin(), plaintext.end()),
            tag
        );
        return {
            {"enc", "v1"},
            {"alg", "aes-256-gcm"},
            {"iv", base64url_encode(iv)},
            {"ciphertext", base64url_encode(ciphertext)},
            {"tag", base64url_encode(tag)},
        };
    }

    nlohmann::json decrypt_session_payload(
        const std::string& path,
        const nlohmann::json& envelope,
        const std::string& bearer_token,
        const std::string& direction
    ) const {
        const auto key = derive_envelope_key(bearer_token, "rageauth-loader-gateway/response/v1");
        const auto plaintext = aes_gcm_decrypt(
            key,
            base64url_decode(envelope.value("iv", "")),
            envelope_aad(direction, path, bearer_token),
            base64url_decode(envelope.value("ciphertext", "")),
            base64url_decode(envelope.value("tag", ""))
        );
        try {
            return nlohmann::json::parse(std::string(plaintext.begin(), plaintext.end()));
        } catch (...) {
            throw GatewayError(0, "Gateway returned invalid encrypted JSON", "invalid_gateway_json");
        }
    }

    std::vector<unsigned char> derive_envelope_key(const std::string& bearer_token, const std::string& info) const {
        const auto prk = hmac_sha256_bytes(bearer_token, proof_key_);
        const std::string prk_string(reinterpret_cast<const char*>(prk.data()), prk.size());
        std::string expand_data = info;
        expand_data.push_back(static_cast<char>(1));
        auto okm = hmac_sha256_bytes(prk_string, expand_data);
        okm.resize(32);
        return okm;
    }

    static std::string envelope_aad(
        const std::string& direction,
        const std::string& path,
        const std::string& bearer_token
    ) {
        return direction + "\nPOST\n" + path + "\n" + bearer_token;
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
    static std::vector<unsigned char> bcrypt_hash(
        LPCWSTR algorithm,
        const std::string& data,
        const std::string* key
    ) {
        BCRYPT_ALG_HANDLE algorithm_handle = nullptr;
        BCRYPT_HASH_HANDLE hash_handle = nullptr;
        DWORD object_length = 0;
        DWORD hash_length = 0;
        DWORD result_size = 0;
        const ULONG flags = key ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0;

        if (BCryptOpenAlgorithmProvider(&algorithm_handle, algorithm, nullptr, flags) != 0) {
            throw GatewayError(0, "Failed to open crypto provider", "crypto_failed");
        }

        BCryptGetProperty(algorithm_handle, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_length), sizeof(object_length), &result_size, 0);
        BCryptGetProperty(algorithm_handle, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_length), sizeof(hash_length), &result_size, 0);

        std::vector<unsigned char> object(object_length);
        std::vector<unsigned char> hash(hash_length);
        PUCHAR key_data = key ? reinterpret_cast<PUCHAR>(const_cast<char*>(key->data())) : nullptr;
        ULONG key_size = key ? static_cast<ULONG>(key->size()) : 0;

        if (BCryptCreateHash(algorithm_handle, &hash_handle, object.data(), object_length, key_data, key_size, 0) != 0 ||
            BCryptHashData(hash_handle, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0) != 0 ||
            BCryptFinishHash(hash_handle, hash.data(), hash_length, 0) != 0) {
            if (hash_handle) {
                BCryptDestroyHash(hash_handle);
            }
            BCryptCloseAlgorithmProvider(algorithm_handle, 0);
            throw GatewayError(0, "Failed to hash payload", "crypto_failed");
        }

        BCryptDestroyHash(hash_handle);
        BCryptCloseAlgorithmProvider(algorithm_handle, 0);
        return hash;
    }

    static std::string sha256_hex(const std::string& data) {
        return bytes_to_hex(bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, nullptr));
    }

    static std::string hmac_sha256_base64url(const std::string& key, const std::string& data) {
        return base64url_encode(bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, &key));
    }

    static std::vector<unsigned char> hmac_sha256_bytes(const std::string& key, const std::string& data) {
        return bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, &key);
    }

    static std::string random_nonce() {
        const auto bytes = random_bytes(32);
        return base64url_encode(bytes);
    }

    static std::vector<unsigned char> random_bytes(size_t size) {
        std::vector<unsigned char> bytes(size);
        if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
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
        BCRYPT_ALG_HANDLE algorithm_handle = nullptr;
        BCRYPT_KEY_HANDLE key_handle = nullptr;
        DWORD object_length = 0;
        DWORD result_size = 0;

        if (BCryptOpenAlgorithmProvider(&algorithm_handle, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) {
            throw GatewayError(0, "Failed to open AES provider", "crypto_failed");
        }
        if (BCryptSetProperty(
            algorithm_handle,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
            static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)),
            0
        ) != 0 ||
            BCryptGetProperty(algorithm_handle, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_length), sizeof(object_length), &result_size, 0) != 0) {
            BCryptCloseAlgorithmProvider(algorithm_handle, 0);
            throw GatewayError(0, "Failed to configure AES-GCM", "crypto_failed");
        }

        std::vector<unsigned char> key_object(object_length);
        if (BCryptGenerateSymmetricKey(
            algorithm_handle,
            &key_handle,
            key_object.data(),
            object_length,
            const_cast<PUCHAR>(key.data()),
            static_cast<ULONG>(key.size()),
            0
        ) != 0) {
            BCryptCloseAlgorithmProvider(algorithm_handle, 0);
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
                key_handle,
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
                BCryptDestroyKey(key_handle);
                BCryptCloseAlgorithmProvider(algorithm_handle, 0);
                throw GatewayError(0, "Failed to size encrypted payload", "crypto_failed");
            }
        }

        std::vector<unsigned char> output(output_size);
        ULONG written = 0;
        const auto status = encrypt
            ? BCryptEncrypt(
                key_handle,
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
                key_handle,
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

        BCryptDestroyKey(key_handle);
        BCryptCloseAlgorithmProvider(algorithm_handle, 0);

        if (status != 0) {
            throw GatewayError(0, "Failed to process encrypted payload", "crypto_failed");
        }
        output.resize(written);
        return output;
    }
#else
    static std::string sha256_hex(const std::string&) {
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

    static void trim_trailing_slash(std::string& value) {
        while (!value.empty() && value.back() == '/') {
            value.pop_back();
        }
    }

    static bool starts_with(const std::string& value, const std::string& prefix) {
        return value.size() >= prefix.size() && value.compare(0, prefix.size(), prefix) == 0;
    }

    static bool is_https_url(const std::string& value) {
        return starts_with(value, "https://");
    }

    static bool is_local_http_url(const std::string& value) {
        return starts_with(value, "http://127.0.0.1") ||
            starts_with(value, "http://localhost") ||
            starts_with(value, "http://[::1]");
    }

    static void validate_hardware_ids(const HardwareIds& hardware) {
        if (hardware.hardware_id.size() < 8 || hardware.hardware_id.size() > 255) {
            throw std::invalid_argument("hardware_id must be between 8 and 255 characters");
        }
        if (hardware.gpu_hardware_id.size() < 8 || hardware.gpu_hardware_id.size() > 255) {
            throw std::invalid_argument("gpu_hardware_id must be between 8 and 255 characters");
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

    void clear_session_secrets() noexcept {
        secure_clear(session_);
        secure_clear(proof_key_);
        session_expires_at_unix_ = 0;
    }

    Config config_;
    mutable std::recursive_mutex session_mutex_;
    std::mutex heartbeat_mutex_;
    std::condition_variable heartbeat_cv_;
    std::thread heartbeat_thread_;
    bool heartbeat_stop_requested_ = true;
    std::string session_;
    std::string proof_key_;
    long long session_expires_at_unix_ = 0;
};

}  // namespace rageauth_loader_gateway
