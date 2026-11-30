#include "enrich/geo_service.hpp"

#include <chrono>
#include <cstdlib>
#include <nlohmann/json.hpp>

#include "net/ipclass.hpp"

namespace tz {

using nlohmann::json;

json geo_to_json(const GeoInfo& g) {
    json j = {{"country_iso", g.country_iso}, {"country", g.country}, {"region", g.region},
              {"city", g.city},               {"asn", g.asn},         {"as_org", g.as_org}};
    if (g.has_location) j["lat"] = g.lat, j["lon"] = g.lon;
    return j;
}

GeoInfo geo_from_json(const json& j) {
    GeoInfo g;
    g.country_iso = j.value("country_iso", "");
    g.country = j.value("country", "");
    g.region = j.value("region", "");
    g.city = j.value("city", "");
    g.asn = j.value("asn", 0u);
    g.as_org = j.value("as_org", "");
    if (j.contains("lat") && j.contains("lon")) {
        g.lat = j["lat"].get<double>();
        g.lon = j["lon"].get<double>();
        g.has_location = true;
    }
    return g;
}

std::vector<std::pair<IpAddr, GeoInfo>> parse_ipapi_batch(const std::string& body, std::string* err) {
    std::vector<std::pair<IpAddr, GeoInfo>> out;
    json j;
    try {
        j = json::parse(body);
    } catch (const std::exception& e) {
        if (err) *err = std::string("bad ip-api response: ") + e.what();
        return out;
    }
    if (!j.is_array()) {
        if (err) *err = "bad ip-api response: not an array";
        return out;
    }
    for (const auto& e : j) {
        if (!e.is_object()) continue;
        auto ip = IpAddr::parse(e.value("query", ""));
        if (!ip) continue;
        GeoInfo g;
        if (e.value("status", "") == "success") {
            g.country_iso = e.value("countryCode", "");
            g.country = e.value("country", "");
            g.region = e.value("regionName", "");
            g.city = e.value("city", "");
            if (e.contains("lat") && e.contains("lon") && e["lat"].is_number() && e["lon"].is_number()) {
                g.lat = e["lat"].get<double>();
                g.lon = e["lon"].get<double>();
                g.has_location = true;
            }
            // "as" looks like "AS15169 Google LLC"
            std::string as = e.value("as", "");
            if (as.rfind("AS", 0) == 0) {
                g.asn = uint32_t(std::strtoul(as.c_str() + 2, nullptr, 10));
                auto sp = as.find(' ');
                if (sp != std::string::npos) g.as_org = as.substr(sp + 1);
            }
            if (g.as_org.empty()) g.as_org = e.value("org", "");
        }
        out.emplace_back(*ip, g);
    }
    return out;
}

GeoService::GeoService(HttpClient& http, Cache* cache, const Config& cfg, Clock clock)
    : http_(http), cache_(cache), clock_(std::move(clock)) {
    configure(cfg);
    th_ = std::thread([this] { worker(); });
}

GeoService::~GeoService() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        quit_ = true;
    }
    cv_.notify_all();
    if (th_.joinable()) th_.join();
}

int64_t GeoService::now_ms() const {
    if (clock_) return clock_();
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

void GeoService::configure(const Config& cfg) {
    db_.close_all();
    if (cfg.geo.mode != GeoMode::Online) db_.open_dir(cfg.geo_dir());
    std::lock_guard<std::mutex> lk(mu_);
    mode_ = cfg.geo.mode;
    net_offline_ = cfg.net.offline;
    proxy_ = cfg.net.proxy;
    last_error_.clear();
    cv_.notify_all();
}

void GeoService::set_callback(Callback cb) {
    std::lock_guard<std::mutex> cl(cb_mu_);
    std::lock_guard<std::mutex> lk(mu_);
    cb_ = std::move(cb);
}

std::optional<GeoInfo> GeoService::lookup(const IpAddr& ip) {
    if (!ip.valid() || is_local_scope(classify(ip))) return std::nullopt;
    GeoMode mode;
    bool online_ok;
    {
        std::lock_guard<std::mutex> lk(mu_);
        mode = mode_;
        online_ok = !net_offline_ && mode != GeoMode::Offline;
    }
    if (mode != GeoMode::Online && db_.any()) {
        GeoInfo g = db_.lookup(ip);
        if (!g.empty() || !online_ok) return g;
    } else if (!online_ok) {
        return std::nullopt;
    }
    if (cache_) {
        if (auto js = cache_->get_geo(ip.str(), kCacheTtlS, now_ms() / 1000)) {
            try {
                return geo_from_json(json::parse(*js));
            } catch (...) {
            }
        }
    }
    std::lock_guard<std::mutex> lk(mu_);
    if (pending_.insert(ip).second) {
        queue_.push_back(ip);
        cv_.notify_all();
    }
    return std::nullopt;
}

bool GeoService::wait_idle(int timeout_ms) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_until(lk, deadline, [this] { return queue_.empty() && in_flight_ == 0; });
}

GeoService::Status GeoService::status() const {
    Status s;
    std::lock_guard<std::mutex> lk(mu_);
    s.mode = to_string(mode_);
    s.offline_db = db_.has_city() || db_.has_country();
    s.online_allowed = !net_offline_ && mode_ != GeoMode::Offline;
    s.queued = int(queue_.size()) + in_flight_;
    s.last_error = last_error_;
    return s;
}

void GeoService::worker() {
    std::unique_lock<std::mutex> lk(mu_);
    for (;;) {
        if (quit_) return;
        if (queue_.empty()) {
            cv_.wait(lk);
            continue;
        }
        // Let a burst of new hops accumulate so one request covers them.
        if (int(queue_.size()) < kBatchMax) {
            cv_.wait_for(lk, std::chrono::milliseconds(250));
            if (quit_) return;
        }
        int64_t now = now_ms();
        int64_t wait = std::max<int64_t>(limiter_.wait_ms(now), backoff_until_ - now);
        if (wait > 0) {
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<int64_t>(wait, 60000)));
            continue;
        }
        if (!limiter_.try_acquire(now)) continue;

        size_t n = std::min<size_t>(queue_.size(), kBatchMax);
        std::vector<IpAddr> batch(queue_.begin(), queue_.begin() + long(n));
        queue_.erase(queue_.begin(), queue_.begin() + long(n));
        in_flight_ = int(n);
        HttpRequest req;
        req.url = endpoint_ + "?fields=status,message,country,countryCode,regionName,city,lat,lon,as,org,query";
        req.proxy = proxy_;
        req.timeout_s = 10;
        lk.unlock();

        json body = json::array();
        for (const auto& ip : batch) body.push_back(ip.str());
        HttpResponse r = http_.post(req, body.dump(), "application/json");
        std::string err;
        std::vector<std::pair<IpAddr, GeoInfo>> results;
        if (r.ok()) results = parse_ipapi_batch(r.body, &err);
        else if (r.status == 429) err = "ip-api rate limit reached; retrying in a minute";
        else if (r.status) err = "ip-api HTTP " + std::to_string(r.status);
        else err = "ip-api unreachable: " + r.error;

        int64_t fetched = now_ms() / 1000;
        if (cache_)
            for (const auto& [ip, g] : results)
                if (!g.empty()) cache_->put_geo(ip.str(), geo_to_json(g).dump(), fetched);

        lk.lock();
        last_error_ = err;
        if (!r.ok()) {
            in_flight_ = 0;
            if (r.status == 429 || ++fail_streak_ < 3) {
                // Put the batch back and retry later.
                backoff_until_ = now_ms() + (r.status == 429 ? 60000 : 15000);
                queue_.insert(queue_.begin(), batch.begin(), batch.end());
            } else {
                // Give up on this batch (no network?); new hops will try again.
                fail_streak_ = 0;
                for (const auto& ip : batch) pending_.erase(ip);
                cv_.notify_all();
            }
            continue;
        }
        fail_streak_ = 0;
        for (const auto& ip : batch) pending_.erase(ip);
        in_flight_ = 0;
        lk.unlock();
        {
            std::lock_guard<std::mutex> cl(cb_mu_);
            Callback cb;
            {
                std::lock_guard<std::mutex> l2(mu_);
                cb = cb_;
            }
            if (cb)
                for (const auto& [ip, g] : results) cb(ip, g);
        }
        lk.lock();
        cv_.notify_all();  // wake wait_idle()
    }
}

}  // namespace tz
