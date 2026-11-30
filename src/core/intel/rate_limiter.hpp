#pragma once
#include <cstdint>
#include <deque>
#include <mutex>

namespace tz {

// Sliding-window limiter matching the VirusTotal public API quota
// (default 4 requests/minute and 500/day; the day resets at 00:00 UTC).
class RateLimiter {
public:
    RateLimiter(int per_minute = 4, int per_day = 500);

    void set_limits(int per_minute, int per_day);
    // Restore today's count (persisted between runs).
    void set_day_usage(int64_t day_index, int used);

    bool try_acquire(int64_t now_ms);
    // 0 when a request is allowed now; -1 when the daily quota is spent.
    int64_t wait_ms(int64_t now_ms) const;

    int used_today(int64_t now_ms) const;
    int per_minute() const { return per_min_; }
    int per_day() const { return per_day_; }
    static int64_t day_index(int64_t now_ms) { return now_ms / 86400000; }

private:
    void prune(int64_t now_ms) const;

    mutable std::mutex mu_;
    int per_min_, per_day_;
    mutable std::deque<int64_t> window_;
    int64_t day_ = -1;
    int day_used_ = 0;
};

}  // namespace tz
