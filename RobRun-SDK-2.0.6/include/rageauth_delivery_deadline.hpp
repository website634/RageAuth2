#pragma once

#include <algorithm>
#include <chrono>

namespace rageauth_rubrun::detail {

using DeliveryClock = std::chrono::steady_clock;
using DeliveryTime = DeliveryClock::time_point;

inline DeliveryTime signed_delivery_deadline(
    long long signed_expiry_seconds,
    DeliveryTime session_deadline,
    DeliveryTime observed,
    std::chrono::system_clock::time_point wall_time
) {
    using namespace std::chrono;
    const auto epoch = wall_time.time_since_epoch();
    const auto whole_seconds = floor<seconds>(epoch);
    const auto wall_seconds = whole_seconds.count();
    constexpr long long max_manifest_horizon_seconds = 7200;
    if (wall_seconds < 0 || signed_expiry_seconds <= wall_seconds ||
        signed_expiry_seconds - wall_seconds > max_manifest_horizon_seconds) return observed;
    const auto remaining = seconds(signed_expiry_seconds - wall_seconds) - (epoch - whole_seconds);
    return std::min(session_deadline, observed + duration_cast<DeliveryClock::duration>(remaining));
}

inline bool delivery_is_current(DeliveryTime deadline, DeliveryTime now = DeliveryClock::now()) {
    return now < deadline;
}

}  // namespace rageauth_rubrun::detail
