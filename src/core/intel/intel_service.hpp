#pragma once
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>

#include "intel/rate_limiter.hpp"
#include "intel/virustotal.hpp"
#include "store/cache.hpp"
#include "store/config.hpp"

namespace tz {

// Background VirusTotal checker: de-duplicated priority queue, persistent
// cache, and a rate limiter tuned to the free API tier. Lookups never block
// the trace; results arrive through the callback on the worker thread.
class IntelService {
public:
    using Callback = std::function<void(const VtVerdict&)>;
    using Clock = std::function<int64_t()>;  // unix ms (injectable for tests)

    struct Status {
        bool enabled = false;
        int queued = 0;
        int used_today = 0;
        int per_day = 0;
        bool quota_exhausted = false;
        int64_t next_slot_ms = 0;  // ms until the next request may be sent
        std::string last_error;
    };

    IntelService(HttpClient& http, Cache* cache, const Config& cfg, Clock clock = nullptr);
    ~IntelService();

    void configure(const Config& cfg);
    void set_callback(Callback cb);

    // Returns a fresh cached verdict immediately when there is one, otherwise
    // queues a lookup (higher priority first) and returns nullopt. Private
    // and reserved IPs are skipped when skip_private is on.
    std::optional<VtVerdict> request(IntelKind kind, const std::string& key, int priority = 0,
                                     bool force = false);
    std::optional<VtVerdict> cached(IntelKind kind, const std::string& key) const;
    void clear_queue();
    Status status() const;

private:
    struct Job {
        IntelKind kind;
        std::string key;
        int priority;
        uint64_t order;
    };
    void worker();
    int64_t now_ms() const { return clock_ ? clock_() : default_now(); }
    static int64_t default_now();

    HttpClient& http_;
    Cache* cache_;
    Clock clock_;
    VtClient client_;
    RateLimiter limiter_;

    mutable std::mutex mu_;
    std::condition_variable cv_;
    IntelConfig cfg_;
    bool offline_ = false;
    Callback cb_;
    std::mutex cb_mu_;  // held while a callback runs
    std::multimap<std::pair<int, uint64_t>, Job> queue_;  // key: (-priority, order)
    std::set<std::pair<int, std::string>> pending_;
    uint64_t order_ = 0;
    std::string last_error_;
    int64_t backoff_until_ = 0;
    bool quit_ = false;
    std::thread th_;
};

}  // namespace tz
