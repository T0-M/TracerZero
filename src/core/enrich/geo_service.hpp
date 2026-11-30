#pragma once
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nlohmann/json_fwd.hpp>

#include "enrich/geodb.hpp"
#include "intel/rate_limiter.hpp"
#include "net/http.hpp"
#include "store/cache.hpp"
#include "store/config.hpp"

namespace tz {

nlohmann::json geo_to_json(const GeoInfo& g);
GeoInfo geo_from_json(const nlohmann::json& j);

// Parse an ip-api.com /batch response. Entries with status != "success"
// (private ranges, invalid queries) are returned with an empty GeoInfo.
std::vector<std::pair<IpAddr, GeoInfo>> parse_ipapi_batch(const std::string& body, std::string* err = nullptr);

// Where hop locations come from.
//
//   Auto    (default) offline database when one is installed and knows the
//           IP, otherwise an online lookup
//   Online  always online (ip-api.com batch API), cached on the device
//   Offline only the downloaded databases; nothing leaves the device
//
// Online lookups are batched (up to 100 IPs per request, so a whole trace
// is usually one call), rate limited to ip-api's free tier of 15 batch
// requests per minute, and cached in SQLite for 30 days.
class GeoService {
public:
    using Callback = std::function<void(const IpAddr&, const GeoInfo&)>;
    using Clock = std::function<int64_t()>;  // unix ms

    struct Status {
        std::string mode;          // "offline", "online" or "auto"
        bool offline_db = false;   // a city/country database is installed
        bool online_allowed = false;
        int queued = 0;
        std::string last_error;
    };

    GeoService(HttpClient& http, Cache* cache, const Config& cfg, Clock clock = nullptr);
    ~GeoService();

    // Re-reads mode/proxy/offline flag and re-opens the offline databases.
    void configure(const Config& cfg);
    void set_callback(Callback cb);

    // Immediate answer from the offline database or cache, otherwise queues
    // an online lookup (result via callback) and returns nullopt. Private
    // and reserved addresses always return nullopt.
    std::optional<GeoInfo> lookup(const IpAddr& ip);

    // Block until queued online lookups finish (CLI and tests).
    bool wait_idle(int timeout_ms);

    Status status() const;
    GeoDb& offline_db() { return db_; }

    static constexpr int kBatchMax = 100;
    static constexpr int64_t kCacheTtlS = 30LL * 24 * 3600;

private:
    void worker();
    int64_t now_ms() const;

    HttpClient& http_;
    Cache* cache_;
    Clock clock_;
    GeoDb db_;
    RateLimiter limiter_{15, 1000000};

    mutable std::mutex mu_;
    std::mutex cb_mu_;
    std::condition_variable cv_;
    GeoMode mode_ = GeoMode::Auto;
    bool net_offline_ = false;
    std::string proxy_;
    std::string endpoint_ = "http://ip-api.com/batch";
    Callback cb_;
    std::vector<IpAddr> queue_;
    std::set<IpAddr> pending_;
    int in_flight_ = 0;
    int64_t backoff_until_ = 0;
    int fail_streak_ = 0;
    std::string last_error_;
    bool quit_ = false;
    std::thread th_;
};

}  // namespace tz
