#include <atomic>

#include "probe/trace_session.hpp"
#include "fake_http.hpp"
#include "trace_model.hpp"
#include "tz_test.hpp"

using namespace tz;

// Tracing to loopback reaches the target at TTL 1. UDP works for any user,
// so this runs everywhere; the full multi-hop tests live in
// tests/integration/netns_test.sh (they need network namespaces).
TEST(trace_loopback_udp) {
    TraceOptions o;
    o.target = "127.0.0.1";
    o.proto = Protocol::Udp;
    o.timeout_ms = 500;
    std::atomic<int> results{0};
    std::string err;
    auto hops = TraceSession::run_blocking(o, [&](const TraceEvent& e) {
        if (e.type == TraceEvent::ProbeResult) ++results;
    }, &err);
    CHECK_EQ(err, std::string());
    REQUIRE(hops.size() == 1);
    CHECK(hops[0].is_destination);
    CHECK_EQ(hops[0].stats.received(), 3u);
    CHECK_EQ(hops[0].primary().str(), std::string("127.0.0.1"));
    CHECK(hops[0].stats.avg() >= 0);
    CHECK(hops[0].stats.avg() < 50);
    CHECK_EQ(results.load(), 3);
}

TEST(trace_loopback_tcp_closed_port_counts_as_reached) {
    TraceOptions o;
    o.target = "127.0.0.1";
    o.proto = Protocol::Tcp;
    o.port = 1;  // closed: the RST still proves we reached the host
    o.timeout_ms = 500;
    std::string err;
    auto hops = TraceSession::run_blocking(o, nullptr, &err);
    CHECK_EQ(err, std::string());
    REQUIRE(hops.size() == 1);
    CHECK(hops[0].is_destination);
    CHECK_EQ(hops[0].flag, std::string("rst"));
}

TEST(trace_loopback_icmp_or_clear_error) {
    TraceOptions o;
    o.target = "127.0.0.1";
    o.proto = Protocol::Icmp;
    o.timeout_ms = 500;
    std::string err;
    auto hops = TraceSession::run_blocking(o, nullptr, &err);
    if (!err.empty()) {
        // Ping sockets disabled for this user: we must say so, not hang.
        CHECK(err.find("ping_group_range") != std::string::npos);
        CHECK(hops.empty());
        return;
    }
    REQUIRE(hops.size() == 1);
    CHECK(hops[0].is_destination);
}

TEST(trace_unknown_interface_and_bad_host) {
    TraceOptions o;
    o.target = "127.0.0.1";
    o.proto = Protocol::Udp;
    o.interface = "nope0";
    std::string err;
    auto hops = TraceSession::run_blocking(o, nullptr, &err);
    CHECK(err.find("nope0") != std::string::npos);
    CHECK(hops.empty());

    o.interface.clear();
    o.target = "this-host-does-not-exist.invalid";
    hops = TraceSession::run_blocking(o, nullptr, &err);
    CHECK(err.find("cannot resolve") != std::string::npos);
}

TEST(trace_stop_is_prompt) {
    TraceOptions o;
    o.target = "127.0.0.1";
    o.proto = Protocol::Udp;
    o.continuous = true;
    o.cycle_interval_ms = 5000;
    TraceSession s(o);
    s.start(nullptr);
    while (s.cycles() < 1) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    auto t0 = std::chrono::steady_clock::now();
    s.stop();
    s.wait();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(ms < 1000);  // does not sit out the 5 s cycle gap
    CHECK(!s.running());
}

TEST(trace_model_merges_geo_for_hops) {
    Config cfg;
    cfg.trace.proto = Protocol::Udp;
    cfg.trace.reverse_dns = false;
    cfg.geo.mode = GeoMode::Offline;
    cfg.geo.dir = std::string(TZ_TEST_DATA) + "/no-such-dir";
    FakeHttp http;
    GeoService geo(http, nullptr, cfg);
    TraceModel m(cfg, &geo, nullptr);
    m.start("127.0.0.1");
    m.wait();
    auto hops = m.hops();
    REQUIRE(hops.size() == 1);
    CHECK(hops[0].cls == IpClass::Loopback);
    CHECK(hops[0].geo.empty());
    CHECK(!hops[0].flagged());
    CHECK(m.revision() > 0);
    CHECK_EQ(m.target(), std::string("127.0.0.1"));
}
