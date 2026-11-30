#pragma once
#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "net/ipaddr.hpp"
#include "probe/probe_socket.hpp"
#include "util/stats.hpp"

namespace tz {

struct TraceOptions {
    std::string target;
    Protocol proto = Protocol::Icmp;
    uint16_t port = 0;          // 0 = protocol default
    int first_ttl = 1;
    int max_hops = 30;
    int probes = 3;             // probes per hop per cycle
    int timeout_ms = 1000;
    int interval_ms = 20;       // gap between probe sends (router ICMP rate limits)
    int parallel_ttls = 6;      // TTLs in flight at once
    int max_silent = 8;         // stop after this many fully silent hops in a row
    int family = AF_UNSPEC;     // AF_UNSPEC = prefer IPv4
    std::string interface;      // empty = kernel default route
    size_t payload = 24;
    bool continuous = false;    // mtr-style repeated cycles
    int cycle_interval_ms = 1000;
    int max_cycles = 0;         // 0 = until stopped (continuous only)
};

struct HopAddr {
    IpAddr addr;
    RttStats stats;
};

struct Hop {
    int ttl = 0;
    std::vector<HopAddr> addrs;  // several when load-balanced (ECMP)
    RttStats stats;              // all probes for this TTL
    std::string flag;            // last annotation (!H, !X, rst ...)
    bool is_destination = false;

    // Address that answered most often, or invalid if none answered.
    IpAddr primary() const;
    bool responded() const { return stats.received() > 0; }
};

struct TraceEvent {
    enum Type {
        Resolved,      // target resolved; `addr` = destination
        ProbeResult,   // one probe answered or timed out
        HopUpdated,    // a hop finished for this cycle
        CycleDone,     // one full pass completed
        Finished,      // trace stopped (done, stopped or error)
        Error,         // `message` describes it; Finished follows
    };
    Type type;
    int ttl = 0;
    int cycle = 0;
    IpAddr addr;
    double rtt_ms = -1;  // -1 = timeout
    std::string message;
};

// Runs a traceroute on a background thread. Thread-safe snapshot access for
// the UI; events are delivered on the engine thread.
class TraceSession {
public:
    using Callback = std::function<void(const TraceEvent&)>;

    explicit TraceSession(TraceOptions opts);
    ~TraceSession();

    void start(Callback cb);
    void stop();         // request stop; returns immediately
    void wait();         // join the worker
    bool running() const { return running_; }

    std::vector<Hop> snapshot() const;
    IpAddr destination() const;
    const TraceOptions& options() const { return opts_; }
    int cycles() const { return cycles_; }
    std::string last_error() const;

    // Synchronous helper for the CLI and tests.
    static std::vector<Hop> run_blocking(const TraceOptions& opts, Callback cb = nullptr,
                                         std::string* error = nullptr);

private:
    void run();
    bool resolve();
    bool run_cycle(int cycle);
    void emit(const TraceEvent& e);

    TraceOptions opts_;
    Callback cb_;
    std::thread th_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> running_{false};
    std::atomic<int> cycles_{0};
    int wake_fd_ = -1;

    mutable std::mutex mu_;
    std::vector<Hop> hops_;
    IpAddr dest_;
    IpAddr source_;
    std::string error_;
    uint16_t seq_ = 1;
};

// Resolve a hostname or literal to an address. family = AF_UNSPEC prefers v4.
bool resolve_target(const std::string& target, int family, IpAddr& out, std::string& err);

}  // namespace tz
