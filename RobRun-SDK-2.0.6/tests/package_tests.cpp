#include "rageauth_rubrun_client.hpp"

#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
namespace rr = rageauth_rubrun;
namespace inv = rageauth_hardware_inventory;
using namespace std::chrono_literals;

void require(bool ok, const char* failure) {
    if (!ok) throw std::runtime_error(failure);
}

void entitlement_tests() {
    const rr::ProductHeartbeat::Time start{};
    rr::ProductHeartbeat short_license(start);
    require(!short_license.allowed(start), "unverified startup allowed");
    short_license.verified(start, start + 2s, false, 12, 20);
    require(short_license.allowed(start + 11s), "unexpired lease denied");
    require(!short_license.allowed(start + 12s), "expired license allowed");
    int stopped = 0;
    const auto stop = [&](rr::StopReason reason) {
        require(reason == rr::StopReason::membership_inactive, "incorrect expiry reason");
        ++stopped;
    };
    require(short_license.dispatch_stop_once(stop, start + 12s), "stop callback missing");
    require(!short_license.dispatch_stop_once(stop, start + 14s) && stopped == 1, "stop callback repeated");
    short_license.verified(start + 13s, start + 14s, true, -1, 20);
    require(!short_license.allowed(start + 14s), "late response reopened terminal lease");

    rr::ProductHeartbeat transient(start);
    transient.verified(start, start, true, -1, 20);
    require(!transient.probe_due(start + 19s) && transient.probe_due(start + 20s), "server interval not used");
    transient.transport_failure(start + 20s);
    require(transient.presence(start + 20s) == rr::Presence::reconnecting && transient.allowed(start + 20s),
            "temporary loss was not bounded by existing lease");
    require(!transient.probe_due(start + 24s) && transient.probe_due(start + 25s), "retry interval incorrect");
    transient.verified(start + 25s, start + 26s, true, -1, 20);
    require(transient.presence(start + 26s) == rr::Presence::online, "recovery not reflected");
    require(!transient.allowed(start + 100s), "stale heartbeat allowed without worker update");

    rr::ProductHeartbeat denied(start);
    denied.verified(start, start, true, -1, 20);
    denied.deny(rr::StopReason::rejected);
    require(!denied.allowed(start), "revoked entitlement was retained");
    rr::ProductHeartbeat malformed(start);
    malformed.verified(start, start, false, -1, 20);
    require(!malformed.allowed(start), "malformed entitlement accepted");
    rr::ProductHeartbeat delayed(start);
    delayed.verified(start, start + 10s, false, 4, 20);
    require(!delayed.allowed(start + 10s), "request latency extended expiry");
    require(rr::is_temporary(rr::sdk::GatewayError(0, "test", "network_error")), "network outage misclassified");
    require(!rr::is_temporary(rr::sdk::GatewayError(0, "test", "tls_pin_mismatch")), "TLS pin error used grace");
    require(!rr::is_temporary(rr::sdk::GatewayError(0, "test", "transport_verification_failed")),
            "TLS verification error used grace");

    rr::ProductHeartbeat outage(start);
    outage.transport_failure(start + 1s);
    require(!outage.allowed(start + 1s), "outage authorized an unverified client");
    outage.verified(start + 6s, start + 6s, false, 20, 10);
    outage.transport_failure(start + 16s);
    outage.transport_failure(start + 21s);
    require(outage.allowed(start + 25s) && !outage.allowed(start + 26s),
            "outage retry changed the membership deadline");
    require(rr::is_temporary(rr::sdk::GatewayError(502, "test", "gateway_upstream_unavailable")),
            "upstream failure did not use the existing lease");
    require(!rr::is_temporary(rr::sdk::GatewayError(503, "test", "error_response_signature_invalid")),
            "invalid signature used outage grace");
    require(!rr::is_temporary(rr::sdk::GatewayError(403, "test", "network_error")),
            "partial rejection used outage grace");
    require(!rr::is_temporary(rr::sdk::GatewayError(401, "test", "rate_limit_exceeded")),
            "rejection status treated as a rate limit");
    require(rr::is_temporary(rr::sdk::GatewayError(429, "test", "rate_limit_exceeded")),
            "alternate rate limit did not use the existing lease");
    require(rr::is_temporary(rr::sdk::GatewayError(429, "test", "rate_limited")),
            "rate limit did not use the existing lease");
    require(!rr::is_temporary(rr::sdk::GatewayError(429, "test", "error_response_signature_missing")),
            "unsigned rate limit used outage grace");
    require(rr::is_temporary(rr::sdk::GatewayError(503, "test", "runtime_store_unavailable")),
            "valid service outage did not use the existing lease");
}

void probe_tests() {
    const rr::ProductHeartbeat::Time start{};
    rr::ProductHeartbeat lease(start);
    {
        const auto first = lease.try_begin_probe(start);
        require(static_cast<bool>(first), "first probe was not reserved");
        bool duplicate_started = false;
        std::thread contender([&] {
            const auto duplicate = lease.try_begin_probe(start);
            duplicate_started = static_cast<bool>(duplicate);
        });
        contender.join();
        require(!duplicate_started && !lease.allowed(start), "overlapping probe or unverified startup");
    }
    {
        const auto retry = lease.try_begin_probe(start);
        require(static_cast<bool>(retry), "probe reservation was not released");
        lease.verified(start, start, false, 180, 10);
    }
    require(!lease.try_begin_probe(start + 9s), "scheduled probe started early");
    {
        const auto next = lease.try_begin_probe(start + 10s);
        require(static_cast<bool>(next), "scheduled probe was not reserved");
        require(lease.observe_membership(start + 10s, start + 11s, false, 7),
                "valid session update was refused");
        lease.transport_failure(start + 12s);
    }
    require(lease.allowed(start + 16s) && !lease.allowed(start + 17s),
            "shortened expiry lost after presence failure");
    require(!lease.try_begin_probe(start + 19s), "terminal lease started a probe");

    rr::ProductHeartbeat no_extension(start);
    no_extension.verified(start, start, false, 20, 10);
    require(no_extension.observe_membership(start + 10s, start + 11s, true, -1),
            "updated lifetime session check was refused");
    no_extension.transport_failure(start + 12s);
    require(!no_extension.allowed(start + 20s), "session check alone extended permission");

    rr::ProductHeartbeat session_bound(start);
    session_bound.verified(start, start + 1s, true, -1, 10, start + 32s);
    require(session_bound.observe_membership(start + 10s, start + 11s, true, -1, start + 55s),
            "valid refreshed session was not observed");
    session_bound.transport_failure(start + 12s);
    require(session_bound.allowed(start + 31s) && !session_bound.allowed(start + 32s),
            "offline grace extended past last fully verified session deadline");
    require(session_bound.dispatch_stop_once([](rr::StopReason reason) {
        require(reason == rr::StopReason::session_expired, "wrong session expiry reason");
    }, start + 32s), "session expiry notification missing");

    rr::ProductHeartbeat rotated(start);
    rotated.verified(start, start + 1s, true, -1, 10, start + 30s);
    rotated.verified(start + 10s, start + 12s, true, -1, 10, start + 50s);
    require(rotated.allowed(start + 31s) && !rotated.allowed(start + 50s),
            "rotated session deadline was not adopted after a verified heartbeat");
}

void upstream_tests() {
    using rr::detail::is_upstream_outage;
    for (long status : {502L, 503L, 504L}) {
        require(is_upstream_outage("/v2/auth/session", status, true, false, "<html>Unavailable"),
                "plain proxy error not recognized");
        require(is_upstream_outage("/v2/presence/heartbeat", status, true, false, ""),
                "empty proxy error not recognized");
    }
    require(!is_upstream_outage("/v2/auth/session", 503, true, true, ""),
            "JSON response bypassed verification");
    require(!is_upstream_outage("/v2/auth/session", 503, true, false, " \n{"),
            "mislabeled JSON response bypassed verification");
    require(!is_upstream_outage("/v2/auth/login", 503, false, false, ""),
            "login accepted outage classification");
    require(!is_upstream_outage("/v2/artifact/download", 503, true, false, ""),
            "download accepted outage classification");
    require(!is_upstream_outage("/v2/presence/heartbeat", 403, true, false, ""),
            "revocation response accepted outage classification");
    require(!is_upstream_outage("/v2/presence/heartbeat", 200, true, false, ""),
            "successful response accepted outage classification");
}

void delivery_deadline_tests() {
    const rr::detail::DeliveryTime steady{};
    const std::chrono::system_clock::time_point wall{1'795'000'000s + 625ms};
    const auto artifact = rr::detail::signed_delivery_deadline(
        1'795'000'002, steady + 20s, steady, wall);
    require(artifact == steady + 1375ms, "signed download expiry was rounded up");
    require(rr::detail::delivery_is_current(artifact, steady + 1374ms),
            "unexpired verified delivery was rejected");
    require(!rr::detail::delivery_is_current(artifact, steady + 1375ms),
            "expired delivery authorization was accepted");

    const auto shorter_session = rr::detail::signed_delivery_deadline(
        1'795'000'003, steady + 1s, steady, wall);
    require(shorter_session == steady + 1s, "manifest extended the gateway session");
    require(!rr::detail::delivery_is_current(shorter_session, steady + 1s),
            "verified content can be released past the session deadline");
    require(rr::detail::signed_delivery_deadline(1'795'000'000, steady + 10s, steady, wall) == steady,
            "an already expired manifest received a deadline");
    require(rr::detail::signed_delivery_deadline(1'795'090'000, steady + 10s, steady, wall) == steady,
            "an out-of-range manifest received a deadline");
}

void inventory_tests() {
    std::vector<inv::Item> rows;
    for (int i = 0; i < 100; ++i) {
        rows.push_back({"memory", std::to_string(i), "part_number", "fixture", true, "smbios"});
    }
    for (const char* category : {"gpu", "system", "processor", "baseboard"}) {
        rows.push_back({category, "0", "identity", "fixture", true, "smbios"});
    }
    require(rows.size() == 104, "laptop fixture size incorrect");
    inv::detail::canonicalize(rows);
    inv::detail::enforce_collection_limits(rows, inv::MAX_BASIC_INVENTORY_ITEMS, inv::MAX_BASIC_INVENTORY_VALUE_BYTES);
    require(rows.size() == 96, "104-entry inventory did not fit the 96-entry limit");
    for (const char* category : {"gpu", "system", "processor", "baseboard"}) {
        require(std::any_of(rows.begin(), rows.end(), [&](const inv::Item& item) { return item.category == category; }),
                "binding-relevant fixture anchor dropped");
    }
    for (auto& item : rows) item.value = std::string(512, 'x');
    inv::detail::enforce_collection_limits(rows, inv::MAX_BASIC_INVENTORY_ITEMS, inv::MAX_BASIC_INVENTORY_VALUE_BYTES);
    require(rows.size() == 48 && inv::detail::inventory_value_bytes(rows) == 24 * 1024, "byte cap not enforced");
    const auto local = inv::collect("robrun-tests-local");
    require(local.items.size() <= 96 && inv::detail::inventory_value_bytes(local.items) <= 24 * 1024,
            "local inventory exceeded server limits");
    std::cout << "Local inventory count: " << local.items.size() << " (no values or identifiers printed)\n";
}
}  // namespace

int main() {
    try {
        entitlement_tests();
        probe_tests();
        upstream_tests();
        delivery_deadline_tests();
        inventory_tests();
        const auto config = rr::make_config();
        require(config.application_id == "9f043da8-ad1e-4418-bff9-2e088d03e0a9" &&
                config.gateway_url == "https://api.ragebyte.xyz/v2-rubrun-loader-gateway" &&
                config.require_tls_public_key_pin && config.require_encrypted_responses &&
                !config.auto_presence_heartbeat && !config.hardware_inventory_provider,
                "Rob Run configuration changed or consent-sensitive feature enabled by default");
        std::cout << "Rob Run SDK tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
