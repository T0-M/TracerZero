#pragma once
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "net/ipaddr.hpp"

namespace tz {

// Asynchronous reverse DNS with a small worker pool and an in-memory cache.
// Callbacks run on a worker thread.
class Resolver {
public:
    using Callback = std::function<void(const IpAddr&, const std::string& name)>;

    explicit Resolver(int workers = 3);
    ~Resolver();

    // Queue a lookup. Cached answers call back immediately on this thread.
    void lookup(const IpAddr& ip, Callback cb);

    // Cached name, or empty if unknown / not yet resolved.
    std::string cached(const IpAddr& ip) const;

    // Blocking single lookup (used by the CLI and tests).
    static std::string reverse(const IpAddr& ip);

private:
    void worker();

    struct Job {
        IpAddr ip;
        Callback cb;
    };
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Job> q_;
    std::map<IpAddr, std::string> cache_;
    std::vector<std::thread> threads_;
    bool quit_ = false;
};

}  // namespace tz
