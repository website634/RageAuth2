#pragma once

#include <string>
#include <vector>
#include <memory>
#include <chrono>
#include <functional>
#include <optional>
#include <stdexcept>
#include <variant>
#include <fstream>
#include <map>
#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/buffer.h>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <set>

namespace authgate {

using json = nlohmann::json;

// Custom exceptions
class AuthgateApiError : public std::runtime_error {
public:
    AuthgateApiError(const std::string& message, int status_code = 0, 
                    const json& response_data = json())
        : std::runtime_error(message), 
          status_code(status_code), 
          response_data(response_data) {}

    int get_status_code() const { return status_code; }
    const json& get_response_data() const { return response_data; }

protected:
    int status_code;
    json response_data;
};

class ValidationError : public AuthgateApiError {
public:
    ValidationError(const std::string& message, int status_code = 422, 
                   const json& response_data = json())
        : AuthgateApiError(message, status_code, response_data) {}

    std::vector<std::pair<std::string, std::string>> get_validation_errors() const {
        std::vector<std::pair<std::string, std::string>> result;
        
        if (response_data.contains("detail") && response_data["detail"].is_array()) {
            for (const auto& error : response_data["detail"]) {
                if (error.contains("loc") && error.contains("msg")) {
                    auto loc = error["loc"];
                    // Extract field name from location array
                    // FastAPI validation errors have location as ["body", "field_name"]
                    std::string field;
                    if (loc.is_array() && !loc.empty()) {
                        field = loc[loc.size() > 1 ? 1 : 0].get<std::string>();
                    }
                    
                    // Skip body prefix which is common in FastAPI validation errors
                    if (!field.empty() && field != "body") {
                        result.emplace_back(field, error["msg"].get<std::string>());
                    }
                }
            }
        }
        
        return result;
    }
};

class AuthenticationError : public AuthgateApiError {
public:
    AuthenticationError(const std::string& message, int status_code = 401, 
                       const json& response_data = json())
        : AuthgateApiError(message, status_code, response_data) {}
};

class AuthorizationError : public AuthgateApiError {
public:
    AuthorizationError(const std::string& message, int status_code = 403, 
                      const json& response_data = json())
        : AuthgateApiError(message, status_code, response_data) {
        // Extract error_code from structured error response if available
        if (!response_data.is_null() && response_data.is_object()) {
            // Check for structured error format (flattened: {error_code, message})
            if (response_data.contains("error_code") && response_data["error_code"].is_string()) {
                error_code = response_data["error_code"].get<std::string>();
            }
        }
    }

    /**
     * Get the error code that specifies the reason for authorization failure.
     * 
     * Returns:
     *     Error code string (e.g., "BANNED", "INACTIVE_MEMBERSHIP") or empty string if not available.
     */
    std::string get_error_code() const {
        return error_code;
    }

private:
    std::string error_code;
};

class NetworkError : public AuthgateApiError {
public:
    NetworkError(const std::string& message)
        : AuthgateApiError(message) {}
};

class ResponseSignatureError : public AuthgateApiError {
public:
    ResponseSignatureError(const std::string& message)
        : AuthgateApiError(message) {}
};

// Forward declaration
class AuthgateAPI;

// Authentication strategies
class AuthStrategy {
public:
    virtual ~AuthStrategy() = default;
    virtual std::map<std::string, std::string> get_headers() const = 0;
    virtual bool can_refresh() const = 0;
    virtual void refresh(AuthgateAPI* api_client) = 0;
};

class TokenAuthStrategy : public AuthStrategy {
public:
    TokenAuthStrategy(const std::string& username = "", 
                     const std::string& password = "",
                     const std::string& license_code = "",
                     const std::string& hardware_id = "",
                     const std::string& gpu_hardware_id = "")
        : username(username), password(password), license_code(license_code), hardware_id(hardware_id), gpu_hardware_id(gpu_hardware_id) {}

    std::map<std::string, std::string> get_headers() const override {
        std::map<std::string, std::string> headers;
        if (!token.empty()) {
            headers["Authorization"] = "Bearer " + token;
        }
        return headers;
    }

    bool can_refresh() const override {
        return (!username.empty() && !password.empty()) || !license_code.empty();
    }

    void refresh(AuthgateAPI* api_client) override;

    std::string token;
    std::string username;
    std::string password;
    std::string license_code;
    std::string hardware_id;
    std::string gpu_hardware_id;
};

class LegacyAuthStrategy : public AuthStrategy {
public:
    LegacyAuthStrategy(const std::string& username = "",
                      const std::string& password = "",
                      const std::string& license_code = "",
                      const std::string& hardware_id = "",
                      const std::string& gpu_hardware_id = "")
        : username(username), password(password), license_code(license_code), hardware_id(hardware_id), gpu_hardware_id(gpu_hardware_id) {}

    std::map<std::string, std::string> get_headers() const override {
        std::map<std::string, std::string> headers;
        if (!username.empty() && !password.empty()) {
            headers["x-api-username"] = username;
            headers["x-api-password"] = password;
        } else if (!license_code.empty()) {
            headers["x-api-license-code"] = license_code;
        }
        
        // Add hardware_id header if provided (required when device authentication is enabled)
        if (!hardware_id.empty()) {
            headers["x-hardware-id"] = hardware_id;
        }
        if (!gpu_hardware_id.empty()) {
            headers["x-gpu-hardware-id"] = gpu_hardware_id;
        }
        
        return headers;
    }

    bool can_refresh() const override {
        return false;  // Legacy auth doesn't need refresh
    }

    void refresh(AuthgateAPI* api_client) override {
        // Legacy auth doesn't support refresh
    }

private:
    std::string username;
    std::string password;
    std::string license_code;
    std::string hardware_id;
    std::string gpu_hardware_id;
};

// Data models
struct Variable {
    std::string name;
    std::string value;
    
    static Variable from_json(const json& j) {
        return {
            .name = j["name"].get<std::string>(),
            .value = j["value"].get<std::string>()
        };
    }
};

struct UserVariable {
    std::string name;
    std::string value;
    
    static UserVariable from_json(const json& j) {
        return {
            .name = j["name"].get<std::string>(),
            .value = j["value"].get<std::string>()
        };
    }
};

struct File {
    std::string id;
    std::string name;
    std::string mime_type;
    bool is_encrypted;
    
    static File from_json(const json& j) {
        return {
            .id = j["id"].get<std::string>(),
            .name = j["name"].get<std::string>(),
            .mime_type = j["mime_type"].get<std::string>(),
            .is_encrypted = j["is_encrypted"].get<bool>()
        };
    }
};

struct Application {
    std::string id;
    std::string name;
    std::vector<Variable> variables;
    std::vector<File> files;
    
    static Application from_json(const json& j) {
        Application app;
        app.id = j["id"].get<std::string>();
        app.name = j["name"].get<std::string>();
        
        app.variables.clear();
        for (const auto& var_json : j["variables"]) {
            app.variables.push_back(Variable::from_json(var_json));
        }
        
        app.files.clear();
        for (const auto& file_json : j["files"]) {
            app.files.push_back(File::from_json(file_json));
        }
        
        return app;
    }
};

struct Membership {
    bool is_active;
    bool is_lifetime;
    // Absolute UTC instant the membership expires, ISO 8601. Empty when lifetime
    // or when no membership time was ever granted. Compute remaining time as
    // active_until - AppContext::server_time.
    std::optional<std::string> active_until;

    static Membership from_json(const json& j) {
        Membership membership;
        membership.is_active = j["is_active"].get<bool>();
        membership.is_lifetime = j["is_lifetime"].get<bool>();
        if (j.contains("active_until") && !j["active_until"].is_null()) {
            membership.active_until = j["active_until"].get<std::string>();
        }
        return membership;
    }
};

struct User {
    std::string id;
    std::string username;
    Membership membership;
    
    static User from_json(const json& j) {
        return {
            .id = j["id"].get<std::string>(),
            .username = j["username"].get<std::string>(),
            .membership = Membership::from_json(j["membership"])
        };
    }
};

struct AppContext {
    Application application;
    std::optional<User> user;
    // Server's current UTC time, ISO 8601. Measure membership.active_until against
    // this rather than the local clock, which may be wrong or tampered with.
    std::string server_time;

    static AppContext from_json(const json& j) {
        AppContext app_context;
        app_context.application = Application::from_json(j["application"]);
        app_context.server_time = j["server_time"].get<std::string>();

        if (j.contains("user") && !j["user"].is_null()) {
            app_context.user = User::from_json(j["user"]);
        }

        return app_context;
    }
};

struct MembershipLicenseAdjustment {
    std::string id;
    std::string occurred_at;  // ISO 8601 format
    std::optional<int> minutes;
    bool grants_lifetime_access;
    bool revokes_lifetime_access;
    std::string license_id;
    std::string type;
    
    static MembershipLicenseAdjustment from_json(const json& j) {
        MembershipLicenseAdjustment adj;
        adj.id = j["id"].get<std::string>();
        adj.occurred_at = j["occurred_at"].get<std::string>();
        
        if (!j["minutes"].is_null()) {
            adj.minutes = j["minutes"].get<int>();
        }
        
        adj.grants_lifetime_access = j["grants_lifetime_access"].get<bool>();
        adj.revokes_lifetime_access = j["revokes_lifetime_access"].get<bool>();
        adj.license_id = j["license_id"].get<std::string>();
        adj.type = j["type"].get<std::string>();
        
        return adj;
    }
};

// Main API client class
class AuthgateAPI {
    friend class TokenAuthStrategy;
    
public:
    AuthgateAPI(const std::string& base_url, 
               const std::string& api_key, 
               const std::string& api_secret,
               const std::string& files_encryption_key,
               const std::string& request_signing_key,
               bool request_signing_enabled,
               const std::string& response_signing_key,
               bool response_signing_enabled,
               bool verify_ssl = true)
        : base_url(base_url), 
          api_key(api_key), 
          api_secret(api_secret),
          request_signing_enabled(request_signing_enabled),
          response_signing_enabled(response_signing_enabled),
          verify_ssl(verify_ssl),
          auth_strategy(nullptr) {
        
        // Decode files_encryption_key from base64
        this->files_encryption_key = base64_decode(files_encryption_key);
        
        // Decode request_signing_key from base64
        this->request_signing_key = base64_decode(request_signing_key);
        
        // Decode response_signing_key from base64 if provided
        if (!response_signing_key.empty()) {
            this->response_signing_key = base64_decode(response_signing_key);
        }
        
        // Initialize curl
        curl_global_init(CURL_GLOBAL_DEFAULT);
    }
    
    ~AuthgateAPI() {
        curl_global_cleanup();
    }
    
    AppContext get_app_context() {
        auto response = request("GET", "/app_context");
        json response_json = std::get<json>(response);
        return AppContext::from_json(response_json);
    }
    
    User sign_up(const std::string& username, const std::string& password, 
                 const std::string& hardware_id = "",
                 const std::string& gpu_hardware_id = "") {
        json data = {
            {"username", username},
            {"password", password},
            {"hardware_id", hardware_id.empty() ? nullptr : json(hardware_id)},
            {"gpu_hardware_id", gpu_hardware_id.empty() ? nullptr : json(gpu_hardware_id)}
        };
        
        auto response = request("POST", "/sign_up", data);
        json response_json = std::get<json>(response);
        return User::from_json(response_json);
    }
    
    User sign_up_with_license_code(const std::string& code, 
                                    const std::string& hardware_id = "",
                                    const std::string& gpu_hardware_id = "") {
        json data = {
            {"code", code},
            {"hardware_id", hardware_id.empty() ? nullptr : json(hardware_id)},
            {"gpu_hardware_id", gpu_hardware_id.empty() ? nullptr : json(gpu_hardware_id)}
        };
        
        auto response = request("POST", "/sign_up_with_license_code", data);
        json response_json = std::get<json>(response);
        return User::from_json(response_json);
    }
    
    MembershipLicenseAdjustment activate_license(const std::string& code,
                                             const std::string& username,
                                             const std::string& password) {
        json data = {
            {"code", code},
            {"username", username},
            {"password", password}
        };
        
        auto response = request("POST", "/activate_license", data);
        json response_json = std::get<json>(response);
        return MembershipLicenseAdjustment::from_json(response_json);
    }
    
    std::vector<uint8_t> download_file(const std::string& file_id, 
                                      bool decrypt = true, 
                                      const std::string& output_path = "") {
        // Download file using the request method
        auto response = request("GET", "/files/" + file_id + "/download", json(), {}, {}, false);
        std::vector<uint8_t> file_data = std::get<std::vector<uint8_t>>(response);
        
        // Decrypt if requested
        if (decrypt) {
            if (file_data.size() < 28) {  // IV (12) + tag (16) = minimum 28 bytes
                throw AuthgateApiError("File data too short for AES-GCM decryption");
            }
            
            // Extract components for AES-GCM decryption
            std::vector<uint8_t> iv(file_data.begin(), file_data.begin() + 12);  // First 12 bytes
            std::vector<uint8_t> tag(file_data.end() - 16, file_data.end());    // Last 16 bytes
            std::vector<uint8_t> ciphertext(file_data.begin() + 12, file_data.end() - 16);  // Everything in between
            
            // Decrypt using AES-GCM
            file_data = decrypt_aes_gcm(ciphertext, tag, iv);
        }
        
        // Write to file if output_path is provided
        if (!output_path.empty()) {
            std::ofstream outfile(output_path, std::ios::binary);
            if (outfile) {
                outfile.write(reinterpret_cast<const char*>(file_data.data()), file_data.size());
                outfile.close();
            } else {
                throw AuthgateApiError("Failed to write file to: " + output_path);
            }
        }
        
        return file_data;
    }
    
    /**
     * Get a user variable by name.
     * 
     * Args:
     *     name: The name of the user variable to retrieve
     * 
     * Returns:
     *     UserVariable if found, std::nullopt if not found
     * 
     * Throws:
     *     AuthenticationError: If authentication fails (401)
     *     AuthorizationError: If authorization fails, e.g., inactive membership (403)
     *     NetworkError: If there's a network error
     *     AuthgateApiError: For any other API errors
     */
    std::optional<UserVariable> get_user_variable(const std::string& name) {
        try {
            auto response = request("GET", "/user_variables/" + name);
            json response_json = std::get<json>(response);
            return UserVariable::from_json(response_json);
        } catch (const AuthgateApiError& e) {
            if (e.get_status_code() == 404) {
                return std::nullopt;
            }
            throw;
        }
    }
    
    /**
     * Get all user variables for the authenticated user.
     * 
     * Returns:
     *     Vector of UserVariable objects
     * 
     * Throws:
     *     AuthenticationError: If authentication fails (401)
     *     AuthorizationError: If authorization fails, e.g., inactive membership (403)
     *     NetworkError: If there's a network error
     *     AuthgateApiError: For any other API errors
     */
    std::vector<UserVariable> get_all_user_variables() {
        auto response = request("GET", "/user_variables");
        json response_json = std::get<json>(response);
        
        std::vector<UserVariable> user_variables;
        for (const auto& var_json : response_json) {
            user_variables.push_back(UserVariable::from_json(var_json));
        }
        return user_variables;
    }
    
    /**
     * Set a user variable (upsert - creates if not exists, updates if exists).
     * 
     * Args:
     *     name: The name of the user variable
     *     value: The value to set
     * 
     * Returns:
     *     UserVariable object with the set value
     * 
     * Throws:
     *     AuthenticationError: If authentication fails (401)
     *     AuthorizationError: If authorization fails, e.g., inactive membership (403)
     *     ValidationError: If the provided data is invalid
     *     NetworkError: If there's a network error
     *     AuthgateApiError: For any other API errors
     */
    UserVariable set_user_variable(const std::string& name, const std::string& value) {
        json data = {{"value", value}};
        auto response = request("PUT", "/user_variables/" + name, data);
        json response_json = std::get<json>(response);
        return UserVariable::from_json(response_json);
    }
    
    void login(std::unique_ptr<AuthStrategy> auth_strategy) {
        // If auth strategy is TokenAuthStrategy, get a token
        if (auto* token_auth = dynamic_cast<TokenAuthStrategy*>(auth_strategy.get())) {
            std::string token = _get_token_from_credentials(
                token_auth->username,
                token_auth->password, 
                token_auth->license_code,
                token_auth->hardware_id,
                token_auth->gpu_hardware_id
            );
            token_auth->token = token;
        }
        
        // Set the auth strategy
        this->auth_strategy = std::move(auth_strategy);
    }
    
    void logout() {
        auth_strategy.reset();
    }
    
private:
    std::string base_url;
    std::string api_key;
    std::string api_secret;
    std::vector<uint8_t> files_encryption_key;
    std::vector<uint8_t> request_signing_key;
    std::vector<uint8_t> response_signing_key;
    bool request_signing_enabled;
    bool response_signing_enabled;
    bool verify_ssl;
    std::unique_ptr<AuthStrategy> auth_strategy;
    
    // Store request signature data for response verification
    struct RequestSignatureData {
        std::string signature;
        int64_t timestamp;
        std::string nonce;
    };
    std::optional<RequestSignatureData> last_request_signature;
    
    std::string _get_token_from_credentials(const std::string& username = "",
                                          const std::string& password = "",
                                          const std::string& license_code = "",
                                          const std::string& hardware_id = "",
                                          const std::string& gpu_hardware_id = "");
    
    // Generate a cryptographically secure nonce
    std::string generate_nonce() {
        unsigned char nonce_bytes[32];
        if (RAND_bytes(nonce_bytes, sizeof(nonce_bytes)) != 1) {
            throw AuthgateApiError("Failed to generate random nonce");
        }
        return base64_url_encode(nonce_bytes, sizeof(nonce_bytes));
    }
    
    // Base64 decode helper
    std::vector<uint8_t> base64_decode(const std::string& encoded) {
        BIO *bio, *b64;
        
        b64 = BIO_new(BIO_f_base64());
        bio = BIO_new_mem_buf(encoded.c_str(), encoded.length());
        bio = BIO_push(b64, bio);
        
        BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
        
        std::vector<uint8_t> decoded(encoded.length());
        int decoded_length = BIO_read(bio, decoded.data(), encoded.length());
        BIO_free_all(bio);
        
        if (decoded_length < 0) {
            throw AuthgateApiError("Failed to decode base64 string");
        }
        
        decoded.resize(decoded_length);
        return decoded;
    }
    
    // Base64 URL-safe encoding (without padding)
    std::string base64_url_encode(const unsigned char* buffer, size_t length) {
        BIO *bio, *b64;
        BUF_MEM *buffer_ptr;
        
        b64 = BIO_new(BIO_f_base64());
        bio = BIO_new(BIO_s_mem());
        bio = BIO_push(b64, bio);
        
        BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
        BIO_write(bio, buffer, length);
        BIO_flush(bio);
        BIO_get_mem_ptr(bio, &buffer_ptr);
        
        std::string result(buffer_ptr->data, buffer_ptr->length);
        BIO_free_all(bio);
        
        // Convert to URL-safe base64 and remove padding
        for (char& c : result) {
            if (c == '+') c = '-';
            else if (c == '/') c = '_';
        }
        result.erase(std::remove(result.begin(), result.end(), '='), result.end());
        
        return result;
    }
    
    // URL encode helper
    std::string url_encode(const std::string& value, CURL* curl) {
        char* encoded = curl_easy_escape(curl, value.c_str(), value.length());
        std::string result(encoded);
        curl_free(encoded);
        return result;
    }
    
    // Parse URL and extract host
    std::string extract_host(const std::string& url) {
        // Simple URL parsing to extract host. Strip default ports because
        // nginx forwards Host via $host, which does not include :80/:443.
        size_t protocol_end = url.find("://");
        if (protocol_end == std::string::npos) {
            return "";
        }

        std::string protocol = url.substr(0, protocol_end);
        size_t host_start = protocol_end + 3;
        size_t host_end = url.find("/", host_start);
        if (host_end == std::string::npos) {
            host_end = url.length();
        }

        std::string host = url.substr(host_start, host_end - host_start);
        if (protocol == "http" && host.size() > 3 && host.rfind(":80") == host.size() - 3) {
            host.resize(host.size() - 3);
        } else if (protocol == "https" && host.size() > 4 && host.rfind(":443") == host.size() - 4) {
            host.resize(host.size() - 4);
        }

        return host;
    }
    
    // Sign request and add signature headers to curl_headers
    void sign_request(const std::string& method,
                     const std::string& url,
                     struct curl_slist*& curl_headers,
                     const std::string& body,
                     std::map<std::string, std::string>& temp_headers) {
        
        CURL* temp_curl = curl_easy_init();
        if (!temp_curl) {
            throw NetworkError("Failed to initialize curl for signing");
        }
        
        // Parse URL to get path and query string
        size_t protocol_end = url.find("://");
        size_t path_start = url.find("/", protocol_end + 3);
        std::string request_path = (path_start != std::string::npos) ? url.substr(path_start) : "/";
        
        // Split path and query
        size_t query_start = request_path.find("?");
        std::string query_string = "";
        if (query_start != std::string::npos) {
            query_string = request_path.substr(query_start + 1);
            request_path = request_path.substr(0, query_start);
        }
        
        // URL encode path (but keep slashes)
        std::string encoded_path;
        for (char c : request_path) {
            if (c == '/') {
                encoded_path += c;
            } else if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
                encoded_path += c;
            } else {
                char hex[4];
                snprintf(hex, sizeof(hex), "%%%02X", static_cast<unsigned char>(c));
                encoded_path += hex;
            }
        }
        request_path = encoded_path;
        
        // Extract host from URL
        std::string host = extract_host(url);
        temp_headers["host"] = host;
        
        // Build sorted headers string (only client-controlled headers)
        std::set<std::string> client_controlled_headers = {
            "content-type", "accept", "host",
            "x-api-key", "x-api-secret",
            "x-api-username", "x-api-password", "x-api-license-code",
            "x-hardware-id",
            "authorization"
        };
        
        std::map<std::string, std::string> headers_to_sign;
        for (const auto& [key, value] : temp_headers) {
            std::string lower_key = key;
            std::transform(lower_key.begin(), lower_key.end(), lower_key.begin(), ::tolower);
            if (client_controlled_headers.count(lower_key)) {
                headers_to_sign[lower_key] = value;
            }
        }
        
        std::string sorted_headers;
        for (const auto& [key, value] : headers_to_sign) {
            if (!sorted_headers.empty()) {
                sorted_headers += "\n";
            }
            sorted_headers += key + ":" + value;
        }
        
        // Compute body hash
        unsigned char body_hash[EVP_MAX_MD_SIZE];
        unsigned int body_hash_len;
        EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
        EVP_DigestInit_ex(md_ctx, EVP_sha256(), nullptr);
        EVP_DigestUpdate(md_ctx, body.c_str(), body.length());
        EVP_DigestFinal_ex(md_ctx, body_hash, &body_hash_len);
        EVP_MD_CTX_free(md_ctx);
        
        std::stringstream body_hash_hex;
        for (unsigned int i = 0; i < body_hash_len; i++) {
            body_hash_hex << std::hex << std::setw(2) << std::setfill('0') << (int)body_hash[i];
        }
        
        // Generate timestamp and nonce
        auto now = std::chrono::system_clock::now();
        auto timestamp = std::chrono::duration_cast<std::chrono::seconds>(
            now.time_since_epoch()
        ).count();
        std::string nonce = generate_nonce();
        
        // Build canonical string (using Unix timestamp as integer)
        std::string canonical_string = 
            method + "\n" +
            request_path + "\n" +
            query_string + "\n" +
            sorted_headers + "\n" +
            body_hash_hex.str() + "\n" +
            std::to_string(timestamp) + "\n" +
            nonce;

        // Generate HMAC-SHA256 signature
        unsigned char hmac_result[EVP_MAX_MD_SIZE];
        unsigned int hmac_len;
        
        HMAC(EVP_sha256(),
             request_signing_key.data(), request_signing_key.size(),
             reinterpret_cast<const unsigned char*>(canonical_string.c_str()), canonical_string.length(),
             hmac_result, &hmac_len);
        
        // Encode to base64url
        std::string signature_b64 = base64_url_encode(hmac_result, hmac_len);
        
        // Add signature headers
        std::string signature_header = "v1,hmac-sha256," + signature_b64;
        temp_headers["x-signature"] = signature_header;
        temp_headers["x-timestamp"] = std::to_string(timestamp);
        temp_headers["x-nonce"] = nonce;
        
        curl_headers = curl_slist_append(curl_headers, ("x-signature: " + signature_header).c_str());
        curl_headers = curl_slist_append(curl_headers, ("x-timestamp: " + std::to_string(timestamp)).c_str());
        curl_headers = curl_slist_append(curl_headers, ("x-nonce: " + nonce).c_str());
        curl_headers = curl_slist_append(curl_headers, ("Host: " + host).c_str());
        
        // Store for response verification
        last_request_signature = RequestSignatureData{
            .signature = signature_header,
            .timestamp = timestamp,
            .nonce = nonce
        };
        
        curl_easy_cleanup(temp_curl);
    }
    
    // CURL write callback for string data
    static size_t WriteCallback(void* contents, size_t size, size_t nmemb, std::string* userp) {
        userp->append((char*)contents, size * nmemb);
        return size * nmemb;
    }
    
    // CURL write callback for binary data
    static size_t WriteBinaryCallback(void* contents, size_t size, size_t nmemb, std::vector<uint8_t>* userp) {
        size_t total_size = size * nmemb;
        uint8_t* data = static_cast<uint8_t*>(contents);
        userp->insert(userp->end(), data, data + total_size);
        return total_size;
    }
    
    // CURL header callback for capturing response headers
    static size_t HeaderCallback(char* buffer, size_t size, size_t nitems, std::map<std::string, std::string>* headers) {
        size_t total_size = size * nitems;
        std::string header_line(buffer, total_size);
        
        // Parse header line (format: "Header-Name: value\r\n")
        size_t colon_pos = header_line.find(':');
        if (colon_pos != std::string::npos) {
            std::string header_name = header_line.substr(0, colon_pos);
            std::string header_value = header_line.substr(colon_pos + 1);
            
            // Trim whitespace
            header_value.erase(0, header_value.find_first_not_of(" \t"));
            header_value.erase(header_value.find_last_not_of(" \t\r\n") + 1);
            
            // Convert header name to lowercase for case-insensitive lookup
            std::transform(header_name.begin(), header_name.end(), header_name.begin(), ::tolower);
            
            (*headers)[header_name] = header_value;
        }
        
        return total_size;
    }
    
    // Verify response signature
    void verify_response_signature(int status_code, 
                                   const std::vector<uint8_t>& response_body,
                                   const std::map<std::string, std::string>& response_headers) {
        if (!response_signing_enabled || response_signing_key.empty()) {
            return;
        }
        
        // Extract signature headers (case-insensitive)
        auto sig_it = response_headers.find("x-signature");
        auto ts_it = response_headers.find("x-timestamp");
        
        if (sig_it == response_headers.end() || ts_it == response_headers.end()) {
            throw ResponseSignatureError("Response signature headers missing (x-signature, x-timestamp)");
        }
        
        std::string signature = sig_it->second;
        std::string timestamp_str = ts_it->second;
        
        int64_t response_timestamp;
        try {
            response_timestamp = std::stoll(timestamp_str);
        } catch (const std::exception& e) {
            throw ResponseSignatureError("Invalid timestamp: " + timestamp_str);
        }
        
        // Compute body hash
        unsigned char body_hash[EVP_MAX_MD_SIZE];
        unsigned int body_hash_len;
        EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
        EVP_DigestInit_ex(md_ctx, EVP_sha256(), nullptr);
        EVP_DigestUpdate(md_ctx, response_body.data(), response_body.size());
        EVP_DigestFinal_ex(md_ctx, body_hash, &body_hash_len);
        EVP_MD_CTX_free(md_ctx);
        
        std::stringstream body_hash_hex;
        for (unsigned int i = 0; i < body_hash_len; i++) {
            body_hash_hex << std::hex << std::setw(2) << std::setfill('0') << (int)body_hash[i];
        }
        
        // Build canonical response string
        std::string canonical_string;
        if (request_signing_enabled && last_request_signature.has_value()) {
            // Bind response to request when request signing is also enabled
            canonical_string = 
                std::to_string(status_code) + "\n" +
                body_hash_hex.str() + "\n" +
                last_request_signature->signature + "\n" +
                std::to_string(last_request_signature->timestamp) + "\n" +
                last_request_signature->nonce + "\n" +
                std::to_string(response_timestamp);
        } else {
            // Simple response signature without request binding
            canonical_string = 
                std::to_string(status_code) + "\n" +
                body_hash_hex.str() + "\n" +
                std::to_string(response_timestamp);
        }
        
        // Generate expected signature
        unsigned char hmac_result[EVP_MAX_MD_SIZE];
        unsigned int hmac_len;
        
        HMAC(EVP_sha256(),
             response_signing_key.data(), response_signing_key.size(),
             reinterpret_cast<const unsigned char*>(canonical_string.c_str()), canonical_string.length(),
             hmac_result, &hmac_len);
        
        // Encode to base64url
        std::string signature_b64 = base64_url_encode(hmac_result, hmac_len);
        std::string expected_signature = "v1,hmac-sha256," + signature_b64;
        
        // Verify signature using constant-time comparison
        if (expected_signature.length() != signature.length() ||
            !std::equal(expected_signature.begin(), expected_signature.end(), 
                       signature.begin(),
                       [](char a, char b) { return a == b; })) {
            throw ResponseSignatureError("Response signature verification failed");
        }
    }
    
    // AES-GCM decryption helper
    std::vector<uint8_t> decrypt_aes_gcm(const std::vector<uint8_t>& ciphertext, 
                                        const std::vector<uint8_t>& tag,
                                        const std::vector<uint8_t>& iv) {
        // files_encryption_key is already decoded from base64
        // Ensure key is 32 bytes for AES-256
        if (files_encryption_key.size() != 32) {
            throw AuthgateApiError("Invalid encryption key size. Expected 32 bytes for AES-256.");
        }
        
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) {
            throw AuthgateApiError("Failed to create cipher context");
        }
        
        // Initialize decryption
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw AuthgateApiError("Failed to initialize AES-GCM decryption");
        }
        
        // Set IV length
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv.size(), nullptr) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw AuthgateApiError("Failed to set IV length");
        }
        
        // Initialize key and IV
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, files_encryption_key.data(), iv.data()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw AuthgateApiError("Failed to set key and IV");
        }
        
        // Set expected tag
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag.size(), 
                               const_cast<void*>(reinterpret_cast<const void*>(tag.data()))) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw AuthgateApiError("Failed to set authentication tag");
        }
        
        // Decrypt
        std::vector<uint8_t> plaintext(ciphertext.size());
        int len = 0;
        
        if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw AuthgateApiError("Failed to decrypt data");
        }
        
        int plaintext_len = len;
        
        // Finalize decryption and verify tag
        if (EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw AuthgateApiError("Decryption failed: authentication tag verification failed");
        }
        
        plaintext_len += len;
        plaintext.resize(plaintext_len);
        
        EVP_CIPHER_CTX_free(ctx);
        return plaintext;
    }
    
    std::variant<json, std::vector<uint8_t>> request(const std::string& method, 
                                                   const std::string& endpoint, 
                                                   const json& data = json(),
                                                   const std::map<std::string, std::string>& headers = {},
                                                   const std::map<std::string, std::string>& params = {},
                                                   bool expect_json = true) {
        
        CURL* curl = curl_easy_init();
        if (!curl) {
            throw NetworkError("Failed to initialize curl");
        }
        
        std::string url = normalize_url(base_url) + normalize_endpoint(endpoint);
        
        // Add query parameters if provided
        if (!params.empty()) {
            url += "?";
            bool first = true;
            for (const auto& [key, value] : params) {
                if (!first) {
                    url += "&";
                }
                url += curl_easy_escape(curl, key.c_str(), 0);
                url += "=";
                url += curl_easy_escape(curl, value.c_str(), 0);
                first = false;
            }
        }
        
        // Set method
        if (method == "POST") {
            curl_easy_setopt(curl, CURLOPT_POST, 1L);
        } else if (method != "GET") {
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
        }
        
        // Set URL
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        
        // Build headers map for signing
        std::map<std::string, std::string> temp_headers;
        temp_headers["x-api-key"] = api_key;
        temp_headers["x-api-secret"] = api_secret;
        
        // Add auth strategy headers if available
        if (auth_strategy) {
            auto auth_headers = auth_strategy->get_headers();
            for (const auto& [key, value] : auth_headers) {
                temp_headers[key] = value;
            }
        }
        
        // Set Accept header (curl always adds Accept: */* by default, so we need to include it in signing)
        if (expect_json) {
            temp_headers["Content-Type"] = "application/json";
            temp_headers["Accept"] = "application/json";
        } else {
            temp_headers["Accept"] = "*/*";
        }
        
        for (const auto& [key, value] : headers) {
            temp_headers[key] = value;
        }
        
        // Set data for POST/PUT/PATCH
        std::string data_str;
        if (!data.empty() && (method == "POST" || method == "PUT" || method == "PATCH")) {
            if (expect_json) {
                data_str = data.dump();
                curl_easy_setopt(curl, CURLOPT_POSTFIELDS, data_str.c_str());
            }
        }
        
        // Build curl headers list
        struct curl_slist* curl_headers = nullptr;
        for (const auto& [key, value] : temp_headers) {
            curl_headers = curl_slist_append(curl_headers, (key + ": " + value).c_str());
        }
        
        // Add request signing if enabled
        if (request_signing_enabled) {
            sign_request(method, url, curl_headers, data_str, temp_headers);
        }
        
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, curl_headers);
        
        // Set SSL verification
        if (!verify_ssl) {
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
        }
        
        // Set write callback based on expected response type
        std::string response_data;
        std::vector<uint8_t> binary_response_data;
        std::map<std::string, std::string> response_headers;
        
        if (expect_json) {
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_data);
        } else {
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteBinaryCallback);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &binary_response_data);
        }
        
        // Set header callback to capture response headers
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, HeaderCallback);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &response_headers);
        
        // Perform the request
        CURLcode res = curl_easy_perform(curl);
        
        // Clean up headers
        curl_slist_free_all(curl_headers);
        
        // Check for errors
        if (res != CURLE_OK) {
            std::string error_msg = curl_easy_strerror(res);
            curl_easy_cleanup(curl);
            throw NetworkError("Network error: " + error_msg);
        }
        
        // Get response code
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        
        // Handle errors first (before cleaning up curl handle in case we need to retry)
        if (http_code >= 400) {
            json error_json;
            if (expect_json && !response_data.empty()) {
                try {
                    error_json = json::parse(response_data);
                } catch (const json::parse_error&) {
                    // Ignore parse errors for error responses
                }
            }
            
            if (http_code == 401) {
                // Try to refresh token if not a login request and strategy supports refresh
                if (endpoint != "/auth/login" && auth_strategy && auth_strategy->can_refresh()) {
                    auth_strategy->refresh(this);
                    
                    // Clear and rebuild headers map with refreshed auth (remove old signature headers)
                    temp_headers.clear();
                    temp_headers["x-api-key"] = api_key;
                    temp_headers["x-api-secret"] = api_secret;
                    
                    // Add refreshed auth strategy headers
                    auto auth_headers = auth_strategy->get_headers();
                    for (const auto& [key, value] : auth_headers) {
                        temp_headers[key] = value;
                    }
                    
                    // Only set JSON headers if expecting JSON
                    if (expect_json) {
                        temp_headers["Content-Type"] = "application/json";
                        temp_headers["Accept"] = "application/json";
                    }
                    
                    for (const auto& [key, value] : headers) {
                        temp_headers[key] = value;
                    }
                    
                    // Rebuild curl headers list
                    curl_headers = nullptr;  // Clear old headers
                    for (const auto& [key, value] : temp_headers) {
                        curl_headers = curl_slist_append(curl_headers, (key + ": " + value).c_str());
                    }
                    
                    // Re-sign the request if signing is enabled
                    if (request_signing_enabled) {
                        sign_request(method, url, curl_headers, data_str, temp_headers);
                    }
                    
                    // Re-apply all CURL options for the retry (since curl handle is still valid)
                    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, curl_headers);
                    
                    // Re-set method
                    if (method == "POST") {
                        curl_easy_setopt(curl, CURLOPT_POST, 1L);
                    } else if (method != "GET") {
                        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
                    }
                    
                    // Re-set URL
                    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
                    
                    // Re-set data for POST/PUT/PATCH
                    if (!data.empty() && (method == "POST" || method == "PUT" || method == "PATCH")) {
                        if (expect_json) {
                            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, data_str.c_str());
                        }
                    }
                    
                    // Re-set SSL verification
                    if (!verify_ssl) {
                        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
                        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
                    }
                    
                    // Re-set write callback based on expected response type
                    if (expect_json) {
                        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
                        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_data);
                    } else {
                        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteBinaryCallback);
                        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &binary_response_data);
                    }
                    
                    // Re-set header callback to capture response headers
                    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, HeaderCallback);
                    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &response_headers);
                    
                    // Reset response data
                    response_data.clear();
                    binary_response_data.clear();
                    response_headers.clear();
                    
                    CURLcode retry_res = curl_easy_perform(curl);
                    curl_slist_free_all(curl_headers);
                    
                    if (retry_res == CURLE_OK) {
                        long retry_http_code = 0;
                        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &retry_http_code);
                        
                        if (retry_http_code < 400) {
                            // Retry succeeded, return the response
                            if (expect_json) {
                                json response_json;
                                if (!response_data.empty()) {
                                    response_json = json::parse(response_data);
                                }
                                
                                // Verify response signature if enabled
                                if (response_signing_enabled) {
                                    std::vector<uint8_t> body_bytes(response_data.begin(), response_data.end());
                                    verify_response_signature(retry_http_code, body_bytes, response_headers);
                                }
                                
                                curl_easy_cleanup(curl);
                                return response_json;
                            } else {
                                // Verify response signature if enabled
                                if (response_signing_enabled) {
                                    verify_response_signature(retry_http_code, binary_response_data, response_headers);
                                }
                                
                                curl_easy_cleanup(curl);
                                return binary_response_data;
                            }
                        }
                    }
                    // If retry also fails, fall through to raise original error
                }
                
                // Clean up before throwing exception
                curl_easy_cleanup(curl);
                throw AuthenticationError("Authentication error", http_code, error_json);
            } else if (http_code == 403) {
                curl_easy_cleanup(curl);
                throw AuthorizationError("Authorization error", http_code, error_json);
            } else if (http_code == 422) {
                curl_easy_cleanup(curl);
                throw ValidationError("Validation error", http_code, error_json);
            } else {
                curl_easy_cleanup(curl);
                throw AuthgateApiError("API error", http_code, error_json);
            }
        }
        
        // Clean up curl handle after successful request
        curl_easy_cleanup(curl);
        
        // Return appropriate response type
        if (expect_json) {
            json response_json;
            try {
                if (!response_data.empty()) {
                    response_json = json::parse(response_data);
                }
            } catch (const json::parse_error& e) {
                throw AuthgateApiError("Failed to parse response: " + std::string(e.what()));
            }
            
            // Verify response signature if enabled
            if (response_signing_enabled) {
                std::vector<uint8_t> body_bytes(response_data.begin(), response_data.end());
                verify_response_signature(http_code, body_bytes, response_headers);
            }
            
            return std::variant<json, std::vector<uint8_t>>(response_json);
        } else {
            // Verify response signature if enabled
            if (response_signing_enabled) {
                verify_response_signature(http_code, binary_response_data, response_headers);
            }
            
            return std::variant<json, std::vector<uint8_t>>(binary_response_data);
        }
    }
    
    std::string normalize_url(const std::string& url) {
        if (url.empty()) {
            return url;
        }
        
        if (url.back() == '/') {
            return url.substr(0, url.size() - 1);
        }
        
        return url;
    }
    
    std::string normalize_endpoint(const std::string& endpoint) {
        if (endpoint.empty()) {
            return endpoint;
        }
        
        if (endpoint.front() != '/') {
            return "/" + endpoint;
        }
        
        return endpoint;
    }
};

} // namespace authgate 
