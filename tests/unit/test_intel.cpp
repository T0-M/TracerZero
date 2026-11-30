#include <atomic>
#include <chrono>
#include <nlohmann/json.hpp>
#include <thread>

#include "fake_http.hpp"
#include "intel/intel_service.hpp"
#include "intel/rate_limiter.hpp"
#include "intel/virustotal.hpp"
#include "tz_test.hpp"

using namespace tz;

static std::string vt_body(int mal, int susp, int harmless, int undetected) {
    nlohmann::json j = {{"data",
                         {{"id", "192.0.2.77"},
                          {"type", "ip_address"},
                          {"attributes",
                           {{"last_analysis_stats",
                             {{"malicious", mal}, {"suspicious", susp}, {"harmless", harmless},
                              {"undetected", undetected}, {"timeout", 0}}},
                            {"reputation", -12},
                            {"last_analysis_date", 1764000000},
                            {"as_owner", "Shady Hosting"},
                            {"country", "US"}}}}}};
    return j.dump();
}

TEST(vt_parse_malicious) {
    auto v = parse_vt_response(IntelKind::Ip, "192.0.2.77", 200, vt_body(7, 2, 60, 25), 1);
    CHECK(v.status == VtVerdict::Malicious);
    CHECK(v.flagged());
    CHECK_EQ(v.malicious, 7);
    CHECK_EQ(v.suspicious, 2);
    CHECK_EQ(v.engines(), 94);
    CHECK_EQ(v.reputation, -12);
    CHECK_EQ(v.as_owner, std::string("Shady Hosting"));
    CHECK_EQ(v.last_analysis_date, int64_t(1764000000));
}

TEST(vt_parse_threshold_and_suspicious) {
    // One engine below a threshold of 3 is only "suspicious" (amber ring).
    auto v = parse_vt_response(IntelKind::Ip, "x", 200, vt_body(1, 0, 70, 20), 3);
    CHECK(v.status == VtVerdict::Suspicious);
    CHECK(!v.flagged());
    auto c = parse_vt_response(IntelKind::Domain, "example.com", 200, vt_body(0, 0, 70, 20), 1);
    CHECK(c.status == VtVerdict::Clean);
    auto s = parse_vt_response(IntelKind::Ip, "x", 200, vt_body(0, 1, 70, 20), 1);
    CHECK(s.status == VtVerdict::Suspicious);
}

TEST(vt_parse_errors) {
    auto nf = parse_vt_response(IntelKind::Domain, "nope.example", 404,
                                R"({"error":{"code":"NotFoundError","message":"x"}})", 1);
    CHECK(nf.status == VtVerdict::NotFound);
    CHECK(nf.cacheable());
    auto bad = parse_vt_response(IntelKind::Ip, "x", 401, R"({"error":{"code":"WrongCredentialsError"}})", 1);
    CHECK(bad.status == VtVerdict::Error);
    CHECK(bad.error.find("API key") != std::string::npos);
    CHECK(!bad.cacheable());
    auto quota = parse_vt_response(IntelKind::Ip, "x", 429, R"({"error":{"code":"QuotaExceededError"}})", 1);
    CHECK(quota.error.find("quota") != std::string::npos);
    auto junk = parse_vt_response(IntelKind::Ip, "x", 200, "not json", 1);
    CHECK(junk.status == VtVerdict::Error);
    auto net = parse_vt_response(IntelKind::Ip, "x", 0, "", 1);
    CHECK(net.status == VtVerdict::Error);
}

TEST(vt_json_roundtrip) {
    auto v = parse_vt_response(IntelKind::Domain, "bad.example", 200, vt_body(5, 1, 50, 30), 1);
    auto r = verdict_from_json(verdict_to_json(v));
    CHECK(r.status == v.status);
    CHECK(r.kind == IntelKind::Domain);
    CHECK_EQ(r.key, v.key);
    CHECK_EQ(r.malicious, 5);
    CHECK_EQ(r.engines(), v.engines());
    CHECK_EQ(r.fetched_at, v.fetched_at);
}

TEST(vt_client_builds_request) {
    FakeHttp http;
    http.on_get = [](const HttpRequest&) { return HttpResponse{200, vt_body(0, 0, 80, 10), ""}; };
    VtClient c(http, "secret-key");
    auto v = c.check(IntelKind::Ip, "192.0.2.77", 1);
    CHECK(v.status == VtVerdict::Clean);
    auto reqs = http.requests();
    REQUIRE(reqs.size() == 1);
    CHECK_EQ(reqs[0].url, std::string("https://www.virustotal.com/api/v3/ip_addresses/192.0.2.77"));
    bool has_key = false;
    for (auto& [k, val] : reqs[0].headers) has_key |= (k == "x-apikey" && val == "secret-key");
    CHECK(has_key);
    c.check(IntelKind::Domain, "example.com", 1);
    CHECK_EQ(http.requests()[1].url, std::string("https://www.virustotal.com/api/v3/domains/example.com"));

    VtClient nokey(http, "");
    CHECK(nokey.check(IntelKind::Ip, "1.1.1.1", 1).status == VtVerdict::Error);
}

TEST(rate_limiter_per_minute_and_day) {
    RateLimiter rl(4, 6);
    int64_t t = 1'700'000'000'000;  // fixed time
    for (int i = 0; i < 4; ++i) CHECK(rl.try_acquire(t + i));
    CHECK(!rl.try_acquire(t + 10));
    CHECK(rl.wait_ms(t + 10) > 59000);
    // A minute after the first request one slot frees up.
    CHECK(rl.try_acquire(t + 60000));
    CHECK(rl.try_acquire(t + 60001));
    // Daily cap of 6 reached.
    CHECK(!rl.try_acquire(t + 200000));
    CHECK_EQ(rl.wait_ms(t + 200000), int64_t(-1));
    CHECK_EQ(rl.used_today(t + 200000), 6);
    // Next UTC day resets.
    int64_t tomorrow = (RateLimiter::day_index(t) + 1) * 86400000 + 5;
    CHECK(rl.try_acquire(tomorrow));
    CHECK_EQ(rl.used_today(tomorrow), 1);
}

TEST(rate_limiter_restores_usage) {
    RateLimiter rl(4, 10);
    int64_t t = 1'700'000'000'000;
    rl.set_day_usage(RateLimiter::day_index(t), 10);
    CHECK(!rl.try_acquire(t));
}

namespace {
Config intel_cfg() {
    Config c;
    c.intel.enabled = true;
    c.intel.api_key = "k";
    c.intel.per_minute = 100;
    c.intel.per_day = 1000;
    return c;
}

template <class F>
bool wait_for(F f, int ms = 3000) {
    for (int i = 0; i < ms / 10; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return f();
}
}  // namespace

TEST(intel_service_priority_dedupe_and_cache) {
    FakeHttp http;
    std::mutex m;
    std::condition_variable cv;
    bool release = false;
    http.on_get = [&](const HttpRequest& r) {
        // Hold the first request so the rest queue up behind it.
        if (r.url.find("first") != std::string::npos) {
            std::unique_lock<std::mutex> lk(m);
            cv.wait(lk, [&] { return release; });
        }
        bool bad = r.url.find("93.184.215.14") != std::string::npos;
        return HttpResponse{200, vt_body(bad ? 7 : 0, 0, 80, 10), ""};
    };
    Cache cache;
    REQUIRE(cache.open(":memory:"));
    IntelService svc(http, &cache, intel_cfg());
    std::mutex om;
    std::vector<std::string> order;
    svc.set_callback([&](const VtVerdict& v) {
        std::lock_guard<std::mutex> lk(om);
        order.push_back(v.key);
    });

    svc.request(IntelKind::Domain, "first.example", 0);
    REQUIRE(wait_for([&] { return http.requests().size() == 1; }));
    svc.request(IntelKind::Ip, "8.8.8.8", 1);
    svc.request(IntelKind::Ip, "93.184.215.14", 1000);   // destination: goes first
    svc.request(IntelKind::Ip, "8.8.4.4", 5);
    svc.request(IntelKind::Ip, "8.8.8.8", 1);    // duplicate: ignored
    svc.request(IntelKind::Ip, "10.0.0.1", 99);       // private: skipped
    CHECK_EQ(svc.status().queued, 3);
    {
        std::lock_guard<std::mutex> lk(m);
        release = true;
    }
    cv.notify_all();
    REQUIRE(wait_for([&] {
        std::lock_guard<std::mutex> lk(om);
        return order.size() == 4;
    }));
    {
        std::lock_guard<std::mutex> lk(om);
        CHECK_EQ(order[0], std::string("first.example"));
        CHECK_EQ(order[1], std::string("93.184.215.14"));
        CHECK_EQ(order[2], std::string("8.8.4.4"));
        CHECK_EQ(order[3], std::string("8.8.8.8"));
    }
    CHECK_EQ(http.requests().size(), size_t(4));

    // Cached now: answered immediately with no HTTP call.
    auto c = svc.request(IntelKind::Ip, "93.184.215.14", 0);
    REQUIRE(c.has_value());
    CHECK(c->flagged());
    CHECK_EQ(http.requests().size(), size_t(4));
    CHECK_EQ(svc.status().used_today, 4);
    CHECK_EQ(cache.get_usage(RateLimiter::day_index(
                 std::chrono::duration_cast<std::chrono::milliseconds>(
                     std::chrono::system_clock::now().time_since_epoch()).count())),
             4);
}

TEST(intel_service_disabled_or_offline_does_nothing) {
    FakeHttp http;
    Config c = intel_cfg();
    c.intel.enabled = false;
    IntelService svc(http, nullptr, c);
    CHECK(!svc.request(IntelKind::Ip, "8.8.8.8").has_value());
    c.intel.enabled = true;
    c.net.offline = true;
    svc.configure(c);
    CHECK(!svc.request(IntelKind::Ip, "8.8.8.8").has_value());
    CHECK_EQ(svc.status().queued, 0);
    CHECK(!svc.status().enabled);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    CHECK(http.requests().empty());
}

TEST(intel_service_bad_key_clears_queue) {
    FakeHttp http;
    http.on_get = [](const HttpRequest&) {
        return HttpResponse{401, R"({"error":{"code":"WrongCredentialsError"}})", ""};
    };
    IntelService svc(http, nullptr, intel_cfg());
    std::atomic<int> errors{0};
    svc.set_callback([&](const VtVerdict& v) { errors += v.status == VtVerdict::Error; });
    svc.request(IntelKind::Ip, "8.8.8.8");
    REQUIRE(wait_for([&] { return errors.load() >= 1; }));
    CHECK(svc.status().last_error.find("API key") != std::string::npos);
    CHECK_EQ(svc.status().queued, 0);
}
