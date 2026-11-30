#include <sys/stat.h>

#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>

#include "store/cache.hpp"
#include "store/config.hpp"
#include "store/export.hpp"
#include "store/fsutil.hpp"
#include "tz_test.hpp"

using namespace tz;

static std::string tmpdir(const char* name) {
    std::string d = std::string(TZ_TEST_DATA) + "/tmp-" + name;
    std::string cmd = "rm -rf '" + d + "'";
    int rc = std::system(cmd.c_str());
    (void)rc;
    make_dirs(d);
    return d;
}

TEST(cache_verdicts_respect_ttl) {
    Cache c;
    REQUIRE(c.open(":memory:"));
    VtVerdict v;
    v.status = VtVerdict::Malicious;
    v.kind = IntelKind::Ip;
    v.key = "192.0.2.77";
    v.malicious = 7;
    v.fetched_at = 1000;
    c.put_verdict(v);
    auto got = c.get_verdict(IntelKind::Ip, "192.0.2.77", 3600, 1000 + 60);
    REQUIRE(got.has_value());
    CHECK_EQ(got->malicious, 7);
    CHECK(!c.get_verdict(IntelKind::Ip, "192.0.2.77", 3600, 1000 + 3601).has_value());
    CHECK(c.get_verdict(IntelKind::Ip, "192.0.2.77", 0, 99999999).has_value());  // 0 = no expiry
    CHECK(!c.get_verdict(IntelKind::Domain, "192.0.2.77", 0, 0).has_value());
    // Errors are never cached.
    VtVerdict e;
    e.status = VtVerdict::Error;
    e.key = "1.1.1.1";
    c.put_verdict(e);
    CHECK(!c.get_verdict(IntelKind::Ip, "1.1.1.1", 0, 0).has_value());
    c.clear_verdicts();
    CHECK(!c.get_verdict(IntelKind::Ip, "192.0.2.77", 0, 0).has_value());
}

TEST(cache_usage_and_recents_persist) {
    std::string d = tmpdir("cache");
    std::string path = d + "/t.db";
    {
        Cache c;
        REQUIRE(c.open(path));
        c.set_usage(20000, 17);
        for (int i = 0; i < 25; ++i) c.add_recent({"host" + std::to_string(i), i, double(i), int64_t(i)}, 20);
        c.add_recent({"host3", 9, 1.5, 100}, 20);  // re-traced: moves to the top
    }
    Cache c;
    REQUIRE(c.open(path));
    CHECK_EQ(c.get_usage(20000), 17);
    CHECK_EQ(c.get_usage(20001), 0);
    auto r = c.recents(50);
    CHECK_EQ(r.size(), size_t(20));
    CHECK_EQ(r[0].target, std::string("host3"));
    CHECK_EQ(r[0].hops, 9);
    CHECK_EQ(r[1].target, std::string("host24"));
}

TEST(config_defaults_and_roundtrip) {
    std::string d = tmpdir("config");
    std::string path = d + "/sub/config.json";
    Config missing = Config::load(path);
    CHECK(missing.trace.proto == Protocol::Icmp);
    CHECK_EQ(missing.trace.max_hops, 30);
    CHECK(!missing.intel.enabled);

    Config c;
    c.trace.interface = "wlan0";
    c.trace.proto = Protocol::Tcp;
    c.trace.tcp_port = 8443;
    c.intel.enabled = true;
    c.intel.api_key = "abc123";
    c.geo.source = GeoSource::MaxMind;
    c.geo.mode = GeoMode::Offline;
    c.map.thresholds.ms = {30, 100, 200};
    c.map.palette = 1;
    REQUIRE(c.save(path));

    struct stat sb {};
    REQUIRE(stat(path.c_str(), &sb) == 0);
    CHECK_EQ(int(sb.st_mode & 0777), 0600);  // holds the API key

    Config r = Config::load(path);
    CHECK_EQ(r.trace.interface, std::string("wlan0"));
    CHECK(r.trace.proto == Protocol::Tcp);
    CHECK_EQ(r.trace.tcp_port, uint16_t(8443));
    CHECK(r.intel.enabled);
    CHECK_EQ(r.intel.api_key, std::string("abc123"));
    CHECK(r.geo.source == GeoSource::MaxMind);
    CHECK(r.geo.mode == GeoMode::Offline);
    CHECK(missing.geo.mode == GeoMode::Auto);  // default: offline DB if present, else online
    CHECK_NEAR(r.map.thresholds.ms[1], 100, 1e-9);
    CHECK_EQ(r.map.palette, 1);

    TraceOptions o = r.trace_options("example.com");
    CHECK_EQ(o.port, uint16_t(8443));
    CHECK_EQ(o.interface, std::string("wlan0"));
    CHECK_EQ(o.target, std::string("example.com"));
}

TEST(config_clamps_bad_values) {
    std::string d = tmpdir("config-bad");
    std::string path = d + "/config.json";
    std::ofstream(path) << R"({"trace":{"max_hops":500,"probes":0,"protocol":"carrier-pigeon","ip_version":5},
                              "intel":{"threshold":-3},"map":{"thresholds_ms":[300,10,100],"palette":9}})";
    Config c = Config::load(path);
    CHECK_EQ(c.trace.max_hops, 64);
    CHECK_EQ(c.trace.probes, 1);
    CHECK(c.trace.proto == Protocol::Icmp);
    CHECK_EQ(c.trace.ip_version, 0);
    CHECK_EQ(c.intel.threshold, 1);
    CHECK_NEAR(c.map.thresholds.ms[0], 10, 1e-9);  // sorted
    CHECK_EQ(c.map.palette, 1);

    std::ofstream(path) << "{ not json";
    std::string err;
    Config def = Config::load(path, &err);
    CHECK(!err.empty());
    CHECK_EQ(def.trace.max_hops, 30);
}

TEST(config_vt_key_precedence) {
    Config c;
    c.intel.api_key = "from-config";
    setenv("TZ_VT_KEY", "from-env", 1);
    CHECK_EQ(c.effective_vt_key(), std::string("from-env"));
    unsetenv("TZ_VT_KEY");
    CHECK_EQ(c.effective_vt_key(), std::string("from-config"));
    std::string d = tmpdir("vtkey");
    setenv("TZ_HOME", d.c_str(), 1);
    make_dirs(d + "/config");
    std::ofstream(d + "/config/vt_key") << "  from-file \n";
    c.intel.api_key.clear();
    CHECK_EQ(c.effective_vt_key(), std::string("from-file"));
    unsetenv("TZ_HOME");
}

TEST(export_json_and_csv) {
    TraceRecord r;
    r.target = "example.com";
    r.destination = *IpAddr::parse("192.0.2.200");
    r.protocol = "icmp";
    r.started_at = 1764547200;
    HopView a;
    a.hop.ttl = 1;
    a.addr = *IpAddr::parse("192.168.1.1");
    a.hop.addrs.push_back({a.addr, {}});
    a.hop.stats.add_sample(1.5);
    a.cls = IpClass::Private;
    a.hostname = "router, \"home\"";
    HopView b;
    b.hop.ttl = 2;
    b.hop.stats.add_loss();
    HopView c;
    c.hop.ttl = 3;
    c.addr = *IpAddr::parse("192.0.2.200");
    c.hop.stats.add_sample(210);
    c.hop.is_destination = true;
    c.geo.country_iso = "GB";
    c.geo.has_location = true;
    c.geo.lat = 51.5;
    c.geo.lon = -0.12;
    VtVerdict v;
    v.status = VtVerdict::Malicious;
    v.malicious = 7;
    c.vt_ip = v;
    r.hops = {a, b, c};

    auto j = trace_to_json(r);
    CHECK_EQ(j["target"].get<std::string>(), std::string("example.com"));
    REQUIRE(j["hops"].size() == 3);
    CHECK(j["hops"][1]["ip"].is_null());
    CHECK(j["hops"][1]["rtt_avg"].is_null());
    CHECK(j["hops"][2]["flagged"].get<bool>());
    CHECK_EQ(j["hops"][2]["geo"]["country"].get<std::string>(), std::string("GB"));
    CHECK_EQ(j["hops"][2]["virustotal_ip"]["malicious"].get<int>(), 7);

    std::string csv = trace_to_csv(r);
    CHECK(csv.find("ttl,ip,hostname") == 0);
    CHECK(csv.find("\"router, \"\"home\"\"\"") != std::string::npos);  // quoted
    CHECK(csv.find("malicious,7") != std::string::npos);

    std::string d = tmpdir("export");
    std::string err;
    std::string base = export_trace(r, d, &err);
    REQUIRE(!base.empty());
    std::ifstream jf(base + ".json"), cf(base + ".csv");
    CHECK(jf.good());
    CHECK(cf.good());
    CHECK(base.find("example.com-") != std::string::npos);
}
