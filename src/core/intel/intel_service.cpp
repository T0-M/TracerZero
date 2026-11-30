#include "intel/intel_service.hpp"

#include <chrono>

#include "net/ipclass.hpp"

namespace tz {

int64_t IntelService::default_now() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

IntelService::IntelService(HttpClient& http, Cache* cache, const Config& cfg, Clock clock)
    : http_(http), cache_(cache), clock_(std::move(clock)), client_(http, "") {
    configure(cfg);
    if (cache_) {
        int64_t day = RateLimiter::day_index(now_ms());
        limiter_.set_day_usage(day, cache_->get_usage(day));
    }
    th_ = std::thread([this] { worker(); });
}

IntelService::~IntelService() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        quit_ = true;
    }
    cv_.notify_all();
    if (th_.joinable()) th_.join();
}

void IntelService::configure(const Config& cfg) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg.intel;
    offline_ = cfg.net.offline;
    client_.set_key(cfg.effective_vt_key());
    client_.set_proxy(cfg.net.proxy);
    limiter_.set_limits(cfg_.per_minute, cfg_.per_day);
    last_error_.clear();
    backoff_until_ = 0;
    cv_.notify_all();
}

void IntelService::set_callback(Callback cb) {
    std::lock_guard<std::mutex> cl(cb_mu_);
    std::lock_guard<std::mutex> lk(mu_);
    cb_ = std::move(cb);
}

std::optional<VtVerdict> IntelService::cached(IntelKind kind, const std::string& key) const {
    if (!cache_) return std::nullopt;
    int64_t ttl_s;
    {
        std::lock_guard<std::mutex> lk(mu_);
        ttl_s = int64_t(cfg_.cache_ttl_h) * 3600;
    }
    return cache_->get_verdict(kind, key, ttl_s, now_ms() / 1000);
}

std::optional<VtVerdict> IntelService::request(IntelKind kind, const std::string& key, int priority,
                                               bool force) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!cfg_.enabled || offline_ || !client_.has_key()) return std::nullopt;
        if (kind == IntelKind::Ip && !cfg_.check_ips) return std::nullopt;
        if (kind == IntelKind::Domain && !cfg_.check_domains) return std::nullopt;
    }
    if (kind == IntelKind::Ip) {
        auto ip = IpAddr::parse(key);
        if (!ip) return std::nullopt;
        std::lock_guard<std::mutex> lk(mu_);
        if (cfg_.skip_private && is_local_scope(classify(*ip))) return std::nullopt;
    }
    if (!force) {
        if (auto c = cached(kind, key)) return c;
    }
    std::lock_guard<std::mutex> lk(mu_);
    auto pk = std::make_pair(int(kind), key);
    if (pending_.count(pk)) {
        // Already queued: bump priority if this request is more urgent.
        for (auto it = queue_.begin(); it != queue_.end(); ++it) {
            if (it->second.kind == kind && it->second.key == key && it->second.priority < priority) {
                Job j = it->second;
                j.priority = priority;
                queue_.erase(it);
                queue_.emplace(std::make_pair(-priority, j.order), j);
                break;
            }
        }
        return std::nullopt;
    }
    pending_.insert(pk);
    Job j{kind, key, priority, order_++};
    queue_.emplace(std::make_pair(-priority, j.order), j);
    cv_.notify_all();
    return std::nullopt;
}

void IntelService::clear_queue() {
    std::lock_guard<std::mutex> lk(mu_);
    queue_.clear();
    pending_.clear();
}

IntelService::Status IntelService::status() const {
    Status s;
    int64_t now = now_ms();
    std::lock_guard<std::mutex> lk(mu_);
    s.enabled = cfg_.enabled && !offline_ && client_.has_key();
    s.queued = int(queue_.size());
    s.used_today = limiter_.used_today(now);
    s.per_day = limiter_.per_day();
    int64_t w = limiter_.wait_ms(now);
    s.quota_exhausted = w < 0;
    s.next_slot_ms = std::max<int64_t>(w < 0 ? 0 : w, backoff_until_ - now);
    s.last_error = last_error_;
    return s;
}

void IntelService::worker() {
    std::unique_lock<std::mutex> lk(mu_);
    for (;;) {
        if (quit_) return;
        if (queue_.empty()) {
            cv_.wait(lk);
            continue;
        }
        int64_t now = now_ms();
        int64_t wait = limiter_.wait_ms(now);
        if (wait < 0) {
            last_error_ = "VirusTotal daily quota used up; resumes at 00:00 UTC";
            int64_t next_day = (RateLimiter::day_index(now) + 1) * 86400000;
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<int64_t>(next_day - now, 60000)));
            continue;
        }
        if (backoff_until_ > now) wait = std::max(wait, backoff_until_ - now);
        if (wait > 0) {
            cv_.wait_for(lk, std::chrono::milliseconds(std::min<int64_t>(wait, 60000)));
            continue;
        }
        Job job = queue_.begin()->second;
        queue_.erase(queue_.begin());
        if (!limiter_.try_acquire(now)) {
            queue_.emplace(std::make_pair(-job.priority, job.order), job);
            continue;
        }
        int threshold = cfg_.threshold;
        int64_t day = RateLimiter::day_index(now);
        int used = limiter_.used_today(now);
        VtClient client = client_;  // copy so configure() can't race the request
        lk.unlock();

        if (cache_) cache_->set_usage(day, used);
        VtVerdict v = client.check(job.kind, job.key, threshold);
        if (cache_) cache_->put_verdict(v);

        lk.lock();
        if (v.status == VtVerdict::Error) {
            last_error_ = v.error;
            if (v.http_status == 429) {
                // Server says slow down: retry this job after a minute.
                backoff_until_ = now_ms() + 60000;
                queue_.emplace(std::make_pair(-job.priority, job.order), job);
                continue;
            }
            if (v.http_status == 401 || v.http_status == 403) {
                queue_.clear();
                pending_.clear();
            }
        } else {
            last_error_.clear();
        }
        pending_.erase({int(job.kind), job.key});
        lk.unlock();
        {
            std::lock_guard<std::mutex> cl(cb_mu_);
            Callback cb;
            {
                std::lock_guard<std::mutex> l2(mu_);
                cb = cb_;
            }
            if (cb) cb(v);
        }
        lk.lock();
    }
}

}  // namespace tz
