#include "enrich/resolver.hpp"

#include <netdb.h>

namespace tz {

Resolver::Resolver(int workers) {
    for (int i = 0; i < workers; ++i) threads_.emplace_back([this] { worker(); });
}

Resolver::~Resolver() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        quit_ = true;
        q_.clear();
    }
    cv_.notify_all();
    for (auto& t : threads_) t.join();
}

std::string Resolver::reverse(const IpAddr& ip) {
    sockaddr_storage ss{};
    socklen_t len = ip.to_sockaddr(ss);
    if (!len) return {};
    char host[NI_MAXHOST] = {0};
    if (getnameinfo(reinterpret_cast<sockaddr*>(&ss), len, host, sizeof host, nullptr, 0, NI_NAMEREQD) != 0)
        return {};
    return host;
}

void Resolver::lookup(const IpAddr& ip, Callback cb) {
    std::unique_lock<std::mutex> lk(mu_);
    auto it = cache_.find(ip);
    if (it != cache_.end()) {
        std::string name = it->second;
        lk.unlock();
        if (cb) cb(ip, name);
        return;
    }
    q_.push_back({ip, std::move(cb)});
    lk.unlock();
    cv_.notify_one();
}

std::string Resolver::cached(const IpAddr& ip) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = cache_.find(ip);
    return it == cache_.end() ? std::string() : it->second;
}

void Resolver::worker() {
    for (;;) {
        Job job;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [this] { return quit_ || !q_.empty(); });
            if (quit_) return;
            job = std::move(q_.front());
            q_.pop_front();
            auto it = cache_.find(job.ip);
            if (it != cache_.end()) {
                std::string name = it->second;
                lk.unlock();
                if (job.cb) job.cb(job.ip, name);
                continue;
            }
        }
        std::string name = reverse(job.ip);
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (quit_) return;
            cache_[job.ip] = name;
        }
        if (job.cb) job.cb(job.ip, name);
    }
}

}  // namespace tz
