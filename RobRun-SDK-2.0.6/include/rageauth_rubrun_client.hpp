#pragma once

#include "rageauth_build_config.hpp"
#include "rageauth_loader_gateway_v2.hpp"
#include "rageauth_product_heartbeat.hpp"

namespace rageauth_rubrun {

namespace sdk = rageauth_loader_gateway_v2;

inline sdk::Config make_config() {
    sdk::Config config;
    config.gateway_url = RAGEAUTH_V2_GATEWAY_URL;
    config.application_id = RAGEAUTH_V2_APPLICATION_ID;
    config.loader_version = RAGEAUTH_V2_LOADER_VERSION;
    config.server_signing_key_id = RAGEAUTH_V2_SIGNING_KEY_ID;
    config.server_signing_public_key = RAGEAUTH_V2_SERVER_PUBLIC_KEY;
    config.secondary_server_signing_key_id = RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID;
    config.secondary_server_signing_public_key = RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY;
    config.pinned_public_key_sha256 = RAGEAUTH_V2_TLS_SPKI_PIN;
    config.trusted_ca_pem = RAGEAUTH_V2_TLS_CA_PEM;
    config.require_tls_public_key_pin = true;
    config.require_encrypted_responses = true;
    config.auto_presence_heartbeat = false;
    return config;
}

inline bool is_temporary(const sdk::GatewayError& error) {
    const long status = error.status_code();
    const bool upstream = status == 502 || status == 503 || status == 504;
    return (error.code() == "network_error" && (status == 0 || upstream ||
                                               (status >= 200 && status < 300))) ||
           (error.code() == "gateway_upstream_unavailable" && upstream) ||
           (status == 429 && (error.code() == "rate_limited" || error.code() == "rate_limit_exceeded")) ||
           (error.code() == "runtime_store_unavailable" && status == 503);
}

inline void poll_product(ProductHeartbeat& lease, sdk::Client& client, const sdk::HardwareIds& hardware) {
    using Clock = ProductHeartbeat::Clock;
    const auto started = Clock::now();
    const auto probe = lease.try_begin_probe(started);
    if (!probe) return;
    try {
        const auto current = client.check_session(hardware);
        if (!current.success || !current.membership.is_active) {
            lease.deny(StopReason::membership_inactive);
            return;
        }
        if (!lease.observe_membership(started, Clock::now(), current.membership.is_lifetime,
                                      current.membership.remaining_seconds,
                                      client.session_expiry_deadline())) return;
        const auto presence = client.heartbeat(hardware);
        if (!presence.success || presence.presence_status != "online") {
            lease.deny(StopReason::verification_failed);
            return;
        }
        lease.verified(started, Clock::now(), current.membership.is_lifetime,
                       current.membership.remaining_seconds, presence.next_heartbeat_seconds,
                       client.session_expiry_deadline());
    } catch (const sdk::GatewayError& error) {
        if (is_temporary(error)) {
            lease.transport_failure();
        } else if (error.code() == "inactive_membership" || error.code() == "license_expired") {
            lease.deny(StopReason::membership_inactive);
        } else if (error.code() == "session_expired") {
            lease.deny(StopReason::session_expired);
        } else if (error.status_code() == 401 || error.status_code() == 403 || error.status_code() == 423) {
            lease.deny(StopReason::rejected);
        } else {
            lease.deny(StopReason::verification_failed);
        }
    } catch (...) {
        lease.deny(StopReason::verification_failed);
    }
}

}  // namespace rageauth_rubrun
