#pragma once

#include <string_view>

namespace rageauth_rubrun::detail {

inline bool is_upstream_outage(std::string_view path, long status, bool authenticated,
                              bool json_content_type, std::string_view body) {
    if (!authenticated || json_content_type ||
        (status != 502 && status != 503 && status != 504) ||
        (path != "/v2/auth/session" && path != "/v2/presence/heartbeat")) return false;

    // A mislabeled JSON envelope still needs protocol verification.
    const auto first = body.find_first_not_of(" \t\r\n");
    return first == body.npos || (body[first] != '{' && body[first] != '[');
}

}  // namespace rageauth_rubrun::detail
