#include "intel/rate_limiter.hpp"

#include <algorithm>

namespace tz {

RateLimiter::RateLimiter(int per_minute, int per_day) : per_min_(per_minute), per_day_(per_day) {}

void RateLimiter::set_limits(int per_minute, int per_day) {
    std::lock_guard<std::mutex> lk(mu_);
    per_min_ = std::max(1, per_minute);
    per_day_ = std::max(1, per_day);
}

void RateLimiter::set_day_usage(int64_t day_index, int used) {
    std::lock_guard<std::mutex> lk(mu_);
    day_ = day_index;
    day_used_ = used;
}

void RateLimiter::prune(int64_t now_ms) const {
    while (!window_.empty() && now_ms - window_.front() >= 60000) window_.pop_front();
}

bool RateLimiter::try_acquire(int64_t now_ms) {
    std::lock_guard<std::mutex> lk(mu_);
    int64_t d = day_index(now_ms);
    if (d != day_) {
        day_ = d;
        day_used_ = 0;
    }
    prune(now_ms);
    if (day_used_ >= per_day_) return false;
    if (int(window_.size()) >= per_min_) return false;
    window_.push_back(now_ms);
    ++day_used_;
    return true;
}

int64_t RateLimiter::wait_ms(int64_t now_ms) const {
    std::lock_guard<std::mutex> lk(mu_);
    int64_t d = day_index(now_ms);
    int used = d == day_ ? day_used_ : 0;
    if (used >= per_day_) return -1;
    prune(now_ms);
    if (int(window_.size()) < per_min_) return 0;
    return std::max<int64_t>(1, 60000 - (now_ms - window_.front()));
}

int RateLimiter::used_today(int64_t now_ms) const {
    std::lock_guard<std::mutex> lk(mu_);
    return day_index(now_ms) == day_ ? day_used_ : 0;
}

}  // namespace tz
