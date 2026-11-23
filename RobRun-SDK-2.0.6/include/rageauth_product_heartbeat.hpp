#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>

namespace rageauth_rubrun {

enum class Presence { awaiting_verification, online, reconnecting, ended };
enum class StopReason { membership_inactive, rejected, verification_failed, heartbeat_timeout, session_expired };

class ProductHeartbeat {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    using Seconds = std::chrono::seconds;

    explicit ProductHeartbeat(Time now = Clock::now())
        : next_probe_(now), last_started_(now), heartbeat_deadline_(now + max_gap_) {}

    class Probe {
    public:
        Probe(const Probe&) = delete;
        Probe& operator=(const Probe&) = delete;
        ~Probe() { if (in_flight_) in_flight_->store(false); }
        explicit operator bool() const noexcept { return in_flight_ != nullptr; }

    private:
        friend class ProductHeartbeat;
        explicit Probe(std::atomic<bool>* in_flight) noexcept : in_flight_(in_flight) {}
        std::atomic<bool>* in_flight_;
    };

    // Reserve one round trip without blocking allowed() during network I/O.
    [[nodiscard]] Probe try_begin_probe(Time now = Clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        expire(now);
        if (ended_ || now < next_probe_ || in_flight_.exchange(true)) return Probe(nullptr);
        return Probe(&in_flight_);
    }

    bool probe_due(Time now = Clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        expire(now);
        return !ended_ && !in_flight_.load() && now >= next_probe_;
    }

    // A session check may tighten an existing lease even if presence then fails.
    bool observe_membership(Time started, Time completed, bool lifetime, long long remaining,
                            Time session_deadline = Time::max()) {
        std::lock_guard<std::mutex> lock(mutex_);
        expire(completed);
        if (!accept_membership(started, completed, lifetime, remaining)) return false;
        membership_deadline_ = std::min(membership_deadline_, deadline(started, lifetime, remaining));
        session_deadline_ = std::min(session_deadline_, session_deadline);
        expire(completed);
        return !ended_;
    }

    void verified(Time started, Time completed, bool lifetime, long long remaining, long interval,
                  Time session_deadline = Time::max()) {
        std::lock_guard<std::mutex> lock(mutex_);
        expire(completed);
        if (!accept_membership(started, completed, lifetime, remaining)) return;
        if (interval < 10 || interval > 60) {
            end(StopReason::verification_failed);
            return;
        }
        last_started_ = started;
        heartbeat_deadline_ = started + max_gap_;
        membership_deadline_ = deadline(started, lifetime, remaining);
        session_deadline_ = session_deadline;
        next_probe_ = started + Seconds(interval);
        state_ = Presence::online;
        has_permission_ = true;
        expire(completed);
    }

    void transport_failure(Time now = Clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        expire(now);
        if (ended_) return;
        state_ = Presence::reconnecting;
        next_probe_ = now + Seconds(5);
    }

    void deny(StopReason reason) {
        std::lock_guard<std::mutex> lock(mutex_);
        end(reason);
    }

    Presence presence(Time now = Clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        expire(now);
        return state_;
    }

    bool allowed(Time now = Clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        expire(now);
        return has_permission_ && !ended_;
    }

    template <class StopCallback>
    bool dispatch_stop_once(StopCallback&& callback, Time now = Clock::now()) {
        std::optional<StopReason> reason;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            expire(now);
            if (!ended_ || stop_reported_) return false;
            reason = ended_;
            stop_reported_ = true;
        }
        callback(*reason);
        return true;
    }

private:
    bool accept_membership(Time started, Time completed, bool lifetime, long long remaining) {
        if (ended_) return false;
        if (started < last_started_ || started > completed || (!lifetime && remaining < 0)) {
            end(StopReason::verification_failed);
            return false;
        }
        if (!lifetime && remaining == 0) {
            end(StopReason::membership_inactive);
            return false;
        }
        return true;
    }

    static Time deadline(Time started, bool lifetime, long long remaining) {
        return !lifetime && remaining <= max_gap_.count()
            ? started + Seconds(remaining) : Time::max();
    }

    void end(StopReason reason) {
        if (ended_) return;
        ended_ = reason;
        state_ = Presence::ended;
        has_permission_ = false;
    }

    void expire(Time now) {
        if (now >= membership_deadline_) end(StopReason::membership_inactive);
        if (now >= session_deadline_) end(StopReason::session_expired);
        if (now >= heartbeat_deadline_) end(StopReason::heartbeat_timeout);
    }

    static constexpr Seconds max_gap_{75};
    std::mutex mutex_;
    std::atomic<bool> in_flight_{false};
    Time next_probe_;
    Time last_started_;
    Time heartbeat_deadline_;
    Time membership_deadline_ = Time::max();
    Time session_deadline_ = Time::max();
    Presence state_ = Presence::awaiting_verification;
    bool has_permission_ = false;
    bool stop_reported_ = false;
    std::optional<StopReason> ended_;
};

}  // namespace rageauth_rubrun
