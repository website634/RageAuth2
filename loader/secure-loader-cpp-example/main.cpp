#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

#include <curl/curl.h>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

static constexpr const char* BACKEND_URL = "http://127.0.0.1:3000";
static constexpr const char* LOADER_VERSION = "1.0.0";

static size_t write_callback(void* contents, size_t size, size_t nmemb, void* userp) {
    auto* output = static_cast<std::string*>(userp);
    output->append(static_cast<char*>(contents), size * nmemb);
    return size * nmemb;
}

static std::string post_json(
    const std::string& url,
    const json& body,
    const std::string& bearer_token = ""
) {
    CURL* curl = curl_easy_init();
    if (!curl) {
        throw std::runtime_error("Failed to initialize HTTP client");
    }

    std::string response;
    std::string payload = body.dump();
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    if (!bearer_token.empty()) {
        std::string authorization = "Authorization: Bearer " + bearer_token;
        headers = curl_slist_append(headers, authorization.c_str());
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);

    CURLcode result = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (result != CURLE_OK) {
        throw std::runtime_error("Network request failed");
    }
    if (status < 200 || status >= 300) {
        throw std::runtime_error("Gateway rejected the request");
    }
    return response;
}

static std::string get_hardware_id() {
    const char* computer_name = std::getenv("COMPUTERNAME");
    if (computer_name && *computer_name) {
        return std::string("win-") + computer_name;
    }
    return "replace-with-stable-hwid";
}

int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);

    try {
        std::cout << "Enter license key: ";
        std::string license;
        std::getline(std::cin, license);

        const std::string hardware_id = get_hardware_id();
        json login_body = {
            {"license", license},
            {"hardware_id", hardware_id},
            {"loader_version", LOADER_VERSION}
        };

        const auto login_response = json::parse(
            post_json(std::string(BACKEND_URL) + "/auth/login", login_body)
        );
        const std::string backend_session = login_response.at("session").get<std::string>();

        json protected_body = {
            {"hardware_id", hardware_id},
            {"loader_version", LOADER_VERSION}
        };
        const auto protected_response = json::parse(
            post_json(
                std::string(BACKEND_URL) + "/protected/action",
                protected_body,
                backend_session
            )
        );

        std::cout << protected_response.value("message", "OK") << "\n";

        post_json(std::string(BACKEND_URL) + "/auth/logout", json::object(), backend_session);
    } catch (const std::exception& ex) {
        std::cerr << "Authentication failed: " << ex.what() << "\n";
        curl_global_cleanup();
        return 1;
    }

    curl_global_cleanup();
    return 0;
}
