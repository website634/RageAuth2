#include "authgate_api.hpp"
#include <iostream>

// TokenAuthStrategy::refresh implementation
void authgate::TokenAuthStrategy::refresh(AuthgateAPI* api_client) {
    if (!can_refresh()) {
        return;
    }
    
    std::string new_token;
    if (!username.empty() && !password.empty()) {
        new_token = api_client->_get_token_from_credentials(username, password, "", hardware_id, gpu_hardware_id);
    } else {
        new_token = api_client->_get_token_from_credentials("", "", license_code, hardware_id, gpu_hardware_id);
    }
    
    token = new_token;
}

// AuthgateAPI::_get_token_from_credentials implementation 
std::string authgate::AuthgateAPI::_get_token_from_credentials(const std::string& username,
                                                             const std::string& password, 
                                                             const std::string& license_code,
                                                             const std::string& hardware_id,
                                                             const std::string& gpu_hardware_id) {
    json credentials;
    if (!username.empty() && !password.empty()) {
        credentials = {
            {"username", username},
            {"password", password}
        };
    } else if (!license_code.empty()) {
        credentials = {
            {"code", license_code}
        };
    } else {
        throw std::invalid_argument("Must provide either username/password or license_code");
    }
    
    json data = {
        {"credentials", credentials},
        {"hardware_id", hardware_id.empty() ? nullptr : json(hardware_id)},
        {"gpu_hardware_id", gpu_hardware_id.empty() ? nullptr : json(gpu_hardware_id)}
    };
    
    auto response = request("POST", "/auth/login", data);
    json response_json = std::get<json>(response);
    
    return response_json["session_token"].get<std::string>();
}

// Example implementation showing how to use the Authgate API client
int main(int argc, char* argv[]) {
    try {
        // Example configuration
        std::string username = "testman";
        std::string password = "testman";
        std::string hardware_id = "some-hardware-id";
        std::string gpu_hardware_id = "some-gpu-hardware-id";
        std::string license_code = "LICENSE-CODE-12345";
        std::string file_id = "00000000-0000-0000-0000-000000000001";
        
        // Set up client
        authgate::AuthgateAPI client(
            "http://localhost:8000/api/integration",
            "AG6exwh0w6esr2pks37jyz38e1lxpxyu",
            "sk_-BXgDwmjhcuMPldWyFRM_TZwZqTJK",
            "BRgk1rdhAmjgBjnghDgnF5x5jmTSjDUMf54dPKJca0Q=",
            "3Kt9lJbN8og+N8vIlIISVYm9kDquwMGyurs+a8ugkrY=",
            true,  // Enable request signing
            "GaOM6JjG2PY0Mjna4c7dJG4LPzFwly/9JBVhYKzXuJg=",
            true   // Enable response signing
        );
        
        // Example 1: Get app context information
        try {
            authgate::AppContext app_context = client.get_app_context();
            std::cout << "Connected to application: " << app_context.application.name << std::endl;
            
            // Display available files
            if (!app_context.application.files.empty()) {
                std::cout << "Available files:" << std::endl;
                for (const auto& file : app_context.application.files) {
                    std::cout << "- " << file.name << " (ID: " << file.id << ", Type: " << file.mime_type 
                             << ", Encrypted: " << (file.is_encrypted ? "Yes" : "No") << ")" << std::endl;
                }
            }
            
            if (app_context.user) {
                const auto& membership = app_context.user->membership;
                std::cout << "Logged in as: " << app_context.user->username << std::endl;
                std::cout << "Membership active: " << (membership.is_active ? "Yes" : "No") << std::endl;
                if (membership.is_lifetime) {
                    std::cout << "Membership: lifetime" << std::endl;
                } else if (membership.active_until) {
                    std::cout << "Membership active until: " << *membership.active_until
                              << " (server time: " << app_context.server_time << ")" << std::endl;
                }
            } else {
                std::cout << "Not logged in" << std::endl;
            }
        } catch (const authgate::AuthenticationError& e) {
            std::cerr << "Authentication error: " << e.what() << std::endl;
        } catch (const authgate::AuthorizationError& e) {
            std::cerr << "Authorization error: " << e.what() << std::endl;
            std::string error_code = e.get_error_code();
            if (error_code == "BANNED") {
                std::cerr << "User is banned from accessing this application" << std::endl;
            } else if (error_code == "INACTIVE_MEMBERSHIP") {
                std::cerr << "User's membership is inactive" << std::endl;
            }
        } catch (const authgate::AuthgateApiError& e) {
            std::cerr << "API error: " << e.what() << std::endl;
        }
        
        // Example 2: Login with token authentication strategy
        try {
            auto token_auth = std::make_unique<authgate::TokenAuthStrategy>(
                username, password, "", hardware_id, gpu_hardware_id
            );
            client.login(std::move(token_auth));
            std::cout << "Logged in with token auth" << std::endl;
        } catch (const authgate::AuthenticationError& e) {
            std::cerr << "Login failed (wrong credentials): " << e.what() << std::endl;
        } catch (const authgate::AuthorizationError& e) {
            std::cerr << "Login failed: " << e.what() << std::endl;
            std::string error_code = e.get_error_code();
            if (error_code == "BANNED") {
                std::cerr << "User is banned from accessing this application" << std::endl;
            } else if (error_code == "INACTIVE_MEMBERSHIP") {
                std::cerr << "User's membership is inactive" << std::endl;
            }
        } catch (const authgate::ValidationError& e) {
            std::cerr << "Validation error:" << std::endl;
            for (const auto& [field, message] : e.get_validation_errors()) {
                std::cerr << "- " << field << ": " << message << std::endl;
            }
        } catch (const authgate::AuthgateApiError& e) {
            std::cerr << "Login error: " << e.what() << std::endl;
        }
        
        // Example 3: Login with legacy authentication strategy  
        // Note: This only saves the credentials and doesn't really login
        // Subsequent requests will fail if the credentials are invalid
        auto legacy_auth = std::make_unique<authgate::LegacyAuthStrategy>(
            username, password, "", hardware_id, gpu_hardware_id
        );
        client.login(std::move(legacy_auth));
        std::cout << "Logged in with legacy auth" << std::endl;

        // Example 4: Sign up a new user
        try {
            authgate::User user = client.sign_up(username, password, hardware_id, gpu_hardware_id);
            std::cout << "Created user with ID: " << user.id << std::endl;
        } catch (const authgate::ValidationError& e) {
            std::cerr << "Validation error:" << std::endl;
            for (const auto& [field, message] : e.get_validation_errors()) {
                std::cerr << "- " << field << ": " << message << std::endl;
            }
        } catch (const authgate::AuthorizationError& e) {
            std::cerr << "Authorization error:" << std::endl;
            std::string error_code = e.get_error_code();
            if (error_code == "BANNED") {
                std::cerr << "User is banned from accessing this application" << std::endl;
            }
        } catch (const authgate::AuthgateApiError& e) {
            std::cerr << "API error: " << e.what() << std::endl;
        }
        
        // Example 5: Sign up a new user with credentials license
        try {
            authgate::User user = client.sign_up_with_license_code(license_code, hardware_id, gpu_hardware_id);
            std::cout << "Created user with license code, ID: " << user.id << std::endl;
            std::cout << "Username: " << user.username << std::endl;
            std::cout << "Membership active: " << (user.membership.is_active ? "Yes" : "No") << std::endl;
        } catch (const authgate::ValidationError& e) {
            std::cerr << "Validation error:" << std::endl;
            for (const auto& [field, message] : e.get_validation_errors()) {
                std::cerr << "- " << field << ": " << message << std::endl;
            }
        } catch (const authgate::AuthorizationError& e) {
            std::cerr << "Authorization error:" << std::endl;
            std::string error_code = e.get_error_code();
            if (error_code == "BANNED") {
                std::cerr << "User is banned from accessing this application" << std::endl;
            }
        } catch (const authgate::AuthgateApiError& e) {
            std::cerr << "API error: " << e.what() << std::endl;
        }
        
        // Example 6: Activate a license
        try {
            authgate::MembershipLicenseAdjustment adjustment = 
                client.activate_license(license_code, username, password);
            
            std::cout << "License activated:" << std::endl;
            std::cout << "- License ID: " << adjustment.license_id << std::endl;
            std::cout << "- Grants lifetime access: " << (adjustment.grants_lifetime_access ? "Yes" : "No") << std::endl;
            std::cout << "- Revokes lifetime access: " << (adjustment.revokes_lifetime_access ? "Yes" : "No") << std::endl;
            
            if (adjustment.grants_lifetime_access) {
                std::cout << "- Lifetime license activated!" << std::endl;
            } else if (adjustment.minutes) {
                std::cout << "- Duration: " << *adjustment.minutes << " minutes" << std::endl;
            }
            
            std::cout << "- Occurred at: " << adjustment.occurred_at << std::endl;
            
        } catch (const authgate::AuthenticationError& e) {
            std::cerr << "License activation failed (wrong credentials): " << e.what() << std::endl;
        } catch (const authgate::AuthorizationError& e) {
            std::cerr << "License activation failed (authorization error): " << e.what() << std::endl;
            std::string error_code = e.get_error_code();
            if (error_code == "BANNED") {
                std::cerr << "User is banned from accessing this application" << std::endl;
            }
        } catch (const authgate::ValidationError& e) {
            std::cerr << "Validation error:" << std::endl;
            for (const auto& [field, message] : e.get_validation_errors()) {
                std::cerr << "- " << field << ": " << message << std::endl;
            }
        } catch (const authgate::AuthgateApiError& e) {
            std::cerr << "API error: " << e.what() << std::endl;
        }
        
        // Example 7: Download a file
        try {
            // Download and decrypt file
            std::vector<uint8_t> file_data = client.download_file(file_id, true, "downloaded_file.bin");
            std::cout << "Downloaded and decrypted file (" << file_data.size() << " bytes)" << std::endl;
            std::cout << "File saved to: downloaded_file.bin" << std::endl;
            
        } catch (const authgate::AuthenticationError& e) {
            std::cerr << "Download failed (not authenticated): " << e.what() << std::endl;
        } catch (const authgate::AuthorizationError& e) {
            std::cerr << "Download failed: " << e.what() << std::endl;
            std::string error_code = e.get_error_code();
            if (error_code == "BANNED") {
                std::cerr << "User is banned from accessing this application" << std::endl;
            } else if (error_code == "INACTIVE_MEMBERSHIP") {
                std::cerr << "User's membership is inactive or no access to this file" << std::endl;
            }
        } catch (const authgate::AuthgateApiError& e) {
            std::cerr << "API error: " << e.what() << std::endl;
        }
        
        // Example 8: User variables
        try {
            // Set a user variable (upsert)
            authgate::UserVariable var = client.set_user_variable("my_setting", "some_value");
            std::cout << "Set user variable: " << var.name << " = " << var.value << std::endl;
            
            // Get a specific user variable
            auto retrieved_var = client.get_user_variable("my_setting");
            if (retrieved_var) {
                std::cout << "Retrieved user variable: " << retrieved_var->name << " = " << retrieved_var->value << std::endl;
            } else {
                std::cout << "User variable not found" << std::endl;
            }
            
            // Get all user variables
            std::vector<authgate::UserVariable> all_vars = client.get_all_user_variables();
            std::cout << "All user variables:" << std::endl;
            for (const auto& v : all_vars) {
                std::cout << "- " << v.name << " = " << v.value << std::endl;
            }
            
        } catch (const authgate::AuthenticationError& e) {
            std::cerr << "User variable operation failed (not authenticated): " << e.what() << std::endl;
        } catch (const authgate::AuthorizationError& e) {
            std::cerr << "User variable operation failed: " << e.what() << std::endl;
        } catch (const authgate::AuthgateApiError& e) {
            std::cerr << "API error: " << e.what() << std::endl;
        }
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
} 
