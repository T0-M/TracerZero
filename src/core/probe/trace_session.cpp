#include "probe/trace_session.hpp"

#include <errno.h>
#include <netdb.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <memory>

#include "net/interfaces.hpp"

namespace tz {

IpAddr Hop::primary() const {
    const HopAddr* best = nullptr;
    for (const auto& a : addrs)
        if (!best || a.stats.received() > best->stats.received()) best = &a;
    return best ? best->addr : IpAddr{};
}

bool resolve_target(const std::string& target, int family, IpAddr& out, std::string& err) {
    if (auto lit = IpAddr::parse(target)) {
        if (family != AF_UNSPEC && lit->family != family) {
            err = "address family does not match the IP version setting";
            return false;
        }
        out = *lit;
        return true;
    }
    addrinfo hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(target.c_str(), nullptr, &hints, &res);
    if (rc != 0) {
        err = gai_strerror(rc);
        return false;
    }
    IpAddr v4, v6;
    for (addrinfo* p = res; p; p = p->ai_next) {
        IpAddr a = IpAddr::from_sockaddr(p->ai_addr);
        if (a.is_v4() && !v4.valid()) v4 = a;
        if (a.is_v6() && !v6.valid()) v6 = a;
    }
    freeaddrinfo(res);
    out = v4.valid() ? v4 : v6;
    if (!out.valid()) {
        err = "no usable address";
        return false;
    }
    return true;
}

TraceSession::TraceSession(TraceOptions opts) : opts_(std::move(opts)) {
    if (opts_.port == 0) opts_.port = default_port(opts_.proto);
    opts_.max_hops = std::clamp(opts_.max_hops, 1, 64);
    opts_.first_ttl = std::clamp(opts_.first_ttl, 1, opts_.max_hops);
    opts_.probes = std::clamp(opts_.probes, 1, 10);
    opts_.parallel_ttls = std::clamp(opts_.parallel_ttls, 1, 32);
    opts_.timeout_ms = std::clamp(opts_.timeout_ms, 50, 10000);
    opts_.interval_ms = std::clamp(opts_.interval_ms, 0, 2000);
    wake_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
}

TraceSession::~TraceSession() {
    stop();
    wait();
    if (wake_fd_ >= 0) ::close(wake_fd_);
}

void TraceSession::start(Callback cb) {
    if (running_) return;
    cb_ = std::move(cb);
    stop_ = false;
    running_ = true;
    th_ = std::thread([this] { run(); });
}

void TraceSession::stop() {
    stop_ = true;
    if (wake_fd_ >= 0) {
        uint64_t one = 1;
        ssize_t n = ::write(wake_fd_, &one, sizeof one);
        (void)n;
    }
}

void TraceSession::wait() {
    if (th_.joinable()) th_.join();
}

std::vector<Hop> TraceSession::snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return hops_;
}

IpAddr TraceSession::destination() const {
    std::lock_guard<std::mutex> lk(mu_);
    return dest_;
}

std::string TraceSession::last_error() const {
    std::lock_guard<std::mutex> lk(mu_);
    return error_;
}

void TraceSession::emit(const TraceEvent& e) {
    if (cb_) cb_(e);
}

bool TraceSession::resolve() {
    int family = opts_.family;
    IpAddr src;
    if (!opts_.interface.empty()) {
        auto all = list_interfaces();
        const NetInterface* ni = find_interface(all, opts_.interface);
        if (!ni) {
            std::lock_guard<std::mutex> lk(mu_);
            error_ = "interface " + opts_.interface + " not found";
            return false;
        }
        // Pick a family the interface can actually source.
        bool has4 = source_address(*ni, AF_INET).valid();
        bool has6 = source_address(*ni, AF_INET6).valid();
        if (family == AF_UNSPEC && !has4 && has6) family = AF_INET6;
        if (family == AF_UNSPEC && has4 && !has6) family = AF_INET;
        if ((family == AF_INET && !has4) || (family == AF_INET6 && !has6) || (!has4 && !has6)) {
            std::lock_guard<std::mutex> lk(mu_);
            error_ = "interface " + opts_.interface + " has no usable address";
            return false;
        }
    }
    IpAddr d;
    std::string err;
    if (!resolve_target(opts_.target, family, d, err)) {
        std::lock_guard<std::mutex> lk(mu_);
        error_ = "cannot resolve " + opts_.target + ": " + err;
        return false;
    }
    if (!opts_.interface.empty()) {
        auto all = list_interfaces();
        if (const NetInterface* ni = find_interface(all, opts_.interface)) src = source_address(*ni, d.family);
    }
    std::lock_guard<std::mutex> lk(mu_);
    dest_ = d;
    source_ = src;
    return true;
}

void TraceSession::run() {
    if (!resolve()) {
        emit({TraceEvent::Error, 0, 0, {}, -1, last_error()});
        emit({TraceEvent::Finished, 0, 0, {}, -1, last_error()});
        running_ = false;
        return;
    }
    emit({TraceEvent::Resolved, 0, 0, destination(), -1, opts_.target});

    int cycle = 0;
    for (;;) {
        bool ok = run_cycle(cycle);
        cycles_ = ++cycle;
        emit({TraceEvent::CycleDone, 0, cycle, {}, -1, {}});
        if (!ok || stop_ || !opts_.continuous) break;
        if (opts_.max_cycles > 0 && cycle >= opts_.max_cycles) break;
        // Sleep between cycles but wake immediately on stop().
        int ep = epoll_create1(EPOLL_CLOEXEC);
        epoll_event ev{EPOLLIN, {}};
        epoll_ctl(ep, EPOLL_CTL_ADD, wake_fd_, &ev);
        epoll_event out;
        epoll_wait(ep, &out, 1, opts_.cycle_interval_ms);
        ::close(ep);
        if (stop_) break;
    }
    emit({TraceEvent::Finished, 0, cycle, {}, -1, last_error()});
    running_ = false;
}

namespace {
struct Inflight {
    ProbeSocket sock;
    int ttl;
};
}  // namespace

bool TraceSession::run_cycle(int cycle) {
    const int P = opts_.probes;
    int max_ttl = opts_.max_hops;
    int dest_ttl = max_ttl + 1;  // lowest TTL known to reach/terminate

    {
        std::lock_guard<std::mutex> lk(mu_);
        if (int(hops_.size()) < max_ttl) {
            for (int t = int(hops_.size()) + 1; t <= max_ttl; ++t) {
                Hop h;
                h.ttl = t;
                hops_.push_back(h);
            }
        }
    }

    // Per-TTL bookkeeping for this cycle.
    std::vector<int> sent(max_ttl + 2, 0), done(max_ttl + 2, 0), answered(max_ttl + 2, 0);
    int next_ttl = opts_.first_ttl, next_q = 0;

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return false;
    epoll_event wev{EPOLLIN, {}};
    wev.data.u64 = UINT64_MAX;
    epoll_ctl(ep, EPOLL_CTL_ADD, wake_fd_, &wev);

    std::map<uint64_t, std::unique_ptr<Inflight>> inflight;
    uint64_t next_id = 1;
    auto now = [] { return std::chrono::steady_clock::now(); };
    auto last_send = now() - std::chrono::hours(1);
    bool fatal = false;

    auto lowest_incomplete = [&] {
        for (int t = opts_.first_ttl; t <= std::min(max_ttl, dest_ttl); ++t)
            if (done[t] < P) return t;
        return std::min(max_ttl, dest_ttl) + 1;
    };

    auto record = [&](int ttl, const ProbeReply* r) {
        TraceEvent ev{TraceEvent::ProbeResult, ttl, cycle, {}, -1, {}};
        {
            std::lock_guard<std::mutex> lk(mu_);
            Hop& h = hops_[ttl - 1];
            if (r && r->kind != ProbeReply::Error) {
                h.stats.add_sample(r->rtt_ms);
                auto it = std::find_if(h.addrs.begin(), h.addrs.end(),
                                       [&](const HopAddr& a) { return a.addr == r->from; });
                if (it == h.addrs.end()) {
                    h.addrs.push_back({r->from, {}});
                    it = h.addrs.end() - 1;
                }
                it->stats.add_sample(r->rtt_ms);
                if (!r->flag.empty()) h.flag = r->flag;
                if (r->kind == ProbeReply::Reached || r->kind == ProbeReply::Unreachable)
                    h.is_destination = r->kind == ProbeReply::Reached;
                ev.addr = r->from;
                ev.rtt_ms = r->rtt_ms;
                ev.message = r->flag;
            } else {
                h.stats.add_loss();
                if (r) ev.message = std::strerror(r->err);
            }
        }
        ++done[ttl];
        if (r && r->kind != ProbeReply::Error) ++answered[ttl];
        emit(ev);
        if (done[ttl] == P) emit({TraceEvent::HopUpdated, ttl, cycle, {}, -1, {}});
    };

    for (;;) {
        if (stop_) break;
        int low = lowest_incomplete();
        int limit = std::min(max_ttl, dest_ttl);

        // Stop early after a long run of silent hops.
        if (opts_.max_silent > 0 && dest_ttl > max_ttl) {
            int silent = 0;
            for (int t = opts_.first_ttl; t < low; ++t) silent = answered[t] ? 0 : silent + 1;
            if (silent >= opts_.max_silent) {
                dest_ttl = low - 1;
                limit = dest_ttl;
            }
        }
        if (low > limit && inflight.empty()) break;

        // Send the next probe if allowed.
        bool can_send = next_ttl <= limit && next_ttl < low + opts_.parallel_ttls &&
                        now() - last_send >= std::chrono::milliseconds(opts_.interval_ms);
        if (can_send) {
            auto inf = std::make_unique<Inflight>();
            inf->ttl = next_ttl;
            ProbeSpec spec;
            spec.proto = opts_.proto;
            spec.dest = destination();
            spec.port = opts_.port;
            spec.ttl = next_ttl;
            spec.seq = seq_++;
            spec.source = source_;
            spec.device = opts_.interface;
            spec.payload = opts_.payload;
            last_send = now();
            if (!inf->sock.start(spec)) {
                int e = inf->sock.error();
                if (e == EACCES || e == EPERM || e == EPROTONOSUPPORT || e == EAFNOSUPPORT ||
                    e == EADDRNOTAVAIL || e == ENETUNREACH) {
                    std::lock_guard<std::mutex> lk(mu_);
                    error_ = std::string("cannot send ") + to_string(opts_.proto) + " probe: " + std::strerror(e);
                    if (opts_.proto == Protocol::Icmp && (e == EACCES || e == EPERM))
                        error_ += " (ICMP needs net.ipv4.ping_group_range to include this user; try UDP)";
                    fatal = true;
                    break;
                }
                ProbeReply r;
                r.kind = ProbeReply::Error;
                r.err = e;
                record(next_ttl, &r);
            } else {
                epoll_event ev{inf->sock.epoll_events(), {}};
                ev.data.u64 = next_id;
                epoll_ctl(ep, EPOLL_CTL_ADD, inf->sock.fd(), &ev);
                inflight.emplace(next_id++, std::move(inf));
            }
            ++sent[next_ttl];
            if (++next_q >= P) {
                next_q = 0;
                ++next_ttl;
            }
            continue;
        }

        // Work out how long to wait: next send slot or nearest timeout.
        int wait_ms = 200;
        if (next_ttl <= limit && next_ttl < low + opts_.parallel_ttls) {
            auto since = std::chrono::duration_cast<std::chrono::milliseconds>(now() - last_send).count();
            wait_ms = std::max<int>(0, opts_.interval_ms - int(since));
        }
        for (auto& [id, inf] : inflight) {
            int left = opts_.timeout_ms - int(inf->sock.elapsed_ms());
            wait_ms = std::min(wait_ms, std::max(0, left));
        }

        epoll_event evs[32];
        int n = epoll_wait(ep, evs, 32, wait_ms);
        for (int i = 0; i < n; ++i) {
            if (evs[i].data.u64 == UINT64_MAX) continue;  // stop() wake
            auto it = inflight.find(evs[i].data.u64);
            if (it == inflight.end()) continue;
            auto r = it->second->sock.on_ready(evs[i].events);
            if (!r) continue;
            int ttl = it->second->ttl;
            if (r->kind == ProbeReply::Reached || r->kind == ProbeReply::Unreachable)
                dest_ttl = std::min(dest_ttl, ttl);
            if (ttl <= std::min(max_ttl, dest_ttl)) record(ttl, &*r);
            epoll_ctl(ep, EPOLL_CTL_DEL, it->second->sock.fd(), nullptr);
            inflight.erase(it);
        }
        // Timeouts.
        for (auto it = inflight.begin(); it != inflight.end();) {
            if (it->second->sock.elapsed_ms() >= opts_.timeout_ms) {
                int ttl = it->second->ttl;
                epoll_ctl(ep, EPOLL_CTL_DEL, it->second->sock.fd(), nullptr);
                it = inflight.erase(it);
                if (ttl <= std::min(max_ttl, dest_ttl)) record(ttl, nullptr);
            } else {
                ++it;
            }
        }
        // Drop probes beyond a newly found destination.
        for (auto it = inflight.begin(); it != inflight.end();) {
            if (it->second->ttl > dest_ttl) {
                epoll_ctl(ep, EPOLL_CTL_DEL, it->second->sock.fd(), nullptr);
                it = inflight.erase(it);
            } else {
                ++it;
            }
        }
    }
    ::close(ep);

    // Trim hops past the destination (or the silent cut-off).
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (fatal && cycle == 0) {
            hops_.clear();
            return false;
        }
        int keep = std::min<int>(int(hops_.size()), std::min(max_ttl, dest_ttl));
        if (cycle == 0) {
            // Stopped early: drop TTLs that were never probed.
            int last_sent = 0;
            for (int t = 1; t <= max_ttl; ++t)
                if (sent[t]) last_sent = t;
            keep = std::min(keep, last_sent);
        }
        if (keep >= 0 && keep < int(hops_.size())) hops_.resize(keep);
    }
    return !fatal;
}

std::vector<Hop> TraceSession::run_blocking(const TraceOptions& opts, Callback cb, std::string* error) {
    TraceSession s(opts);
    s.start(std::move(cb));
    s.wait();
    if (error) *error = s.last_error();
    return s.snapshot();
}

}  // namespace tz
