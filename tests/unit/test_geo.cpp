#include <cstdlib>
#include <fstream>
#include <map>
#include <mutex>
#include <nlohmann/json.hpp>
#include <thread>

#include "enrich/geo_sanity.hpp"
#include "enrich/geo_service.hpp"
#include "enrich/geodb.hpp"
#include "enrich/geoip_updater.hpp"
#include "fake_http.hpp"
#include "store/fsutil.hpp"
#include "trace_model.hpp"
#include "tz_test.hpp"

using namespace tz;

static std::string data(const char* f) { return std::string(TZ_TEST_DATA) + "/" + f; }

static std::string fresh_dir(const char* name) {
    std::string d = data(name);
    int rc = std::system(("rm -rf '" + d + "'").c_str());
    (void)rc;
    return d;
}

TEST(geodb_city_and_asn_lookup) {
    GeoDb g;
    std::string err;
    REQUIRE(g.open_city(data("test-city.mmdb"), &err));
    REQUIRE(g.open_asn(data("test-asn.mmdb"), &err));
    auto mel = g.lookup(*IpAddr::parse("203.0.113.9"));
    CHECK(mel.has_location);
    CHECK_NEAR(mel.lat, -37.8136, 1e-4);
    CHECK_NEAR(mel.lon, 144.9631, 1e-4);
    CHECK_EQ(mel.country_iso, std::string("AU"));
    CHECK_EQ(mel.country, std::string("Australia"));
    CHECK_EQ(mel.city, std::string("Melbourne"));
    CHECK_EQ(mel.region, std::string("Victoria"));
    CHECK_EQ(mel.asn, 64500u);
    CHECK_EQ(mel.as_org, std::string("Example ISP"));

    auto lon = g.lookup(*IpAddr::parse("192.0.2.200"));
    CHECK_EQ(lon.country_iso, std::string("GB"));
    CHECK(lon.city.empty());
    CHECK_EQ(lon.asn, 0u);

    auto none = g.lookup(*IpAddr::parse("8.8.8.8"));
    CHECK(none.empty());
}

TEST(geodb_missing_files_are_harmless) {
    GeoDb g;
    std::string err;
    CHECK(!g.open_city("/nonexistent/city.mmdb", &err));
    CHECK(!err.empty());
    CHECK(!g.any());
    CHECK(g.lookup(*IpAddr::parse("203.0.113.9")).empty());
    MmdbFile f;
    CHECK(!f.open(data("test-city.mmdb.gz"), &err));  // compressed: not a database
}

TEST(dbip_urls_fall_back_a_month) {
    auto u = dbip_urls(GeoKind::City, 2026, 1);
    REQUIRE(u.size() == 2);
    CHECK_EQ(u[0], std::string("https://download.db-ip.com/free/dbip-city-lite-2026-01.mmdb.gz"));
    CHECK_EQ(u[1], std::string("https://download.db-ip.com/free/dbip-city-lite-2025-12.mmdb.gz"));
    CHECK_EQ(dbip_urls(GeoKind::Asn, 2026, 11)[0],
             std::string("https://download.db-ip.com/free/dbip-asn-lite-2026-11.mmdb.gz"));
    CHECK(maxmind_url(GeoKind::City).find("GeoLite2-City/download?suffix=tar.gz") != std::string::npos);
}

TEST(geoip_update_dbip_with_fallback) {
    std::string dir = fresh_dir("geo-dbip");
    FakeHttp http;
    int calls = 0;
    http.on_download = [&](const HttpRequest&) -> std::pair<long, std::string> {
        // This month's file is not published yet; last month's is.
        return ++calls == 1 ? std::make_pair(404L, std::string()) : std::make_pair(200L, data("test-city.mmdb.gz"));
    };
    GeoUpdateOptions o;
    o.dir = dir;
    o.kind = GeoKind::City;
    std::string err;
    REQUIRE(update_geoip(http, o, nullptr, nullptr, &err));
    CHECK_EQ(calls, 2);
    auto st = geoip_status(dir, GeoKind::City);
    CHECK(st.installed);
    CHECK_EQ(st.source, std::string("dbip"));
    CHECK_EQ(st.version.size(), size_t(7));  // YYYY-MM
    CHECK(st.size > 100);

    GeoDb g;
    REQUIRE(g.open_dir(dir));
    CHECK_EQ(g.lookup(*IpAddr::parse("198.51.100.17")).city, std::string("Los Angeles"));

    CHECK(geoip_delete(dir, GeoKind::City));
    CHECK(!geoip_status(dir, GeoKind::City).installed);
}

TEST(geoip_update_rejects_bad_download) {
    std::string dir = fresh_dir("geo-bad");
    make_dirs(dir);
    std::ofstream(dir + "/junk.gz") << "this is not gzip";
    FakeHttp http;
    http.on_download = [&](const HttpRequest&) { return std::make_pair(200L, dir + "/junk.gz"); };
    GeoUpdateOptions o;
    o.dir = dir;
    std::string err;
    CHECK(!update_geoip(http, o, nullptr, nullptr, &err));
    CHECK(!err.empty());
    CHECK(!geoip_status(dir, GeoKind::City).installed);  // nothing half-installed

    http.on_download = [&](const HttpRequest&) { return std::make_pair(404L, std::string()); };
    CHECK(!update_geoip(http, o, nullptr, nullptr, &err));
    CHECK(err.find("404") != std::string::npos);
}

TEST(geoip_update_maxmind_tarball) {
    std::string dir = fresh_dir("geo-mm");
    FakeHttp http;
    http.on_download = [&](const HttpRequest&) { return std::make_pair(200L, data("test-city.tar.gz")); };
    GeoUpdateOptions o;
    o.dir = dir;
    o.source = GeoSource::MaxMind;
    std::string err;
    CHECK(!update_geoip(http, o, nullptr, nullptr, &err));  // no credentials
    CHECK(err.find("licence key") != std::string::npos);
    o.maxmind_account = "123";
    o.maxmind_key = "abc";
    REQUIRE(update_geoip(http, o, nullptr, nullptr, &err));
    auto reqs = http.requests();
    REQUIRE(!reqs.empty());
    CHECK_EQ(reqs.back().userpwd, std::string("123:abc"));
    auto st = geoip_status(dir, GeoKind::City);
    CHECK(st.installed);
    CHECK_EQ(st.source, std::string("maxmind"));
    CHECK_EQ(st.version, std::string("2025-12-01"));  // build_epoch of the test file
}

// ---------------------------------------------------------------- online

static const char* kIpApiBatch = R"([
  {"status":"success","country":"United States","countryCode":"US","regionName":"California",
   "city":"Mountain View","lat":37.4056,"lon":-122.0775,"as":"AS15169 Google LLC","org":"Google Public DNS",
   "query":"8.8.8.8"},
  {"status":"success","country":"Australia","countryCode":"AU","regionName":"Queensland",
   "city":"South Brisbane","lat":-27.4766,"lon":153.0166,"as":"AS13335 Cloudflare, Inc.","org":"APNIC",
   "query":"1.1.1.1"},
  {"status":"fail","message":"private range","query":"10.0.0.1"}
])";

TEST(ipapi_batch_parse) {
    std::string err;
    auto r = parse_ipapi_batch(kIpApiBatch, &err);
    REQUIRE(r.size() == 3);
    CHECK_EQ(r[0].first.str(), std::string("8.8.8.8"));
    CHECK(r[0].second.has_location);
    CHECK_NEAR(r[0].second.lat, 37.4056, 1e-4);
    CHECK_EQ(r[0].second.city, std::string("Mountain View"));
    CHECK_EQ(r[0].second.country_iso, std::string("US"));
    CHECK_EQ(r[0].second.asn, 15169u);
    CHECK_EQ(r[0].second.as_org, std::string("Google LLC"));
    CHECK_EQ(r[1].second.as_org, std::string("Cloudflare, Inc."));
    CHECK(r[2].second.empty());
    CHECK(parse_ipapi_batch("{oops", &err).empty());
    CHECK(!err.empty());
}

TEST(geo_json_roundtrip) {
    GeoInfo g;
    g.country_iso = "AU";
    g.city = "Melbourne";
    g.has_location = true;
    g.lat = -37.8;
    g.lon = 144.9;
    g.asn = 64500;
    GeoInfo r = geo_from_json(geo_to_json(g));
    CHECK(r.has_location);
    CHECK_NEAR(r.lon, 144.9, 1e-9);
    CHECK_EQ(r.city, std::string("Melbourne"));
    CHECK_EQ(r.asn, 64500u);
    GeoInfo none = geo_from_json(geo_to_json(GeoInfo{}));
    CHECK(!none.has_location);
}

namespace {
struct GeoRecorder {
    std::mutex m;
    std::map<std::string, GeoInfo> got;
    GeoService::Callback cb() {
        return [this](const IpAddr& ip, const GeoInfo& g) {
            std::lock_guard<std::mutex> lk(m);
            got[ip.str()] = g;
        };
    }
    size_t size() {
        std::lock_guard<std::mutex> lk(m);
        return got.size();
    }
};
}  // namespace

TEST(geo_service_online_batches_and_caches) {
    FakeHttp http;
    http.on_post = [](const HttpRequest&, const std::string&) { return HttpResponse{200, kIpApiBatch, ""}; };
    Cache cache;
    REQUIRE(cache.open(":memory:"));
    Config cfg;
    cfg.geo.mode = GeoMode::Online;
    GeoService geo(http, &cache, cfg);
    GeoRecorder rec;
    geo.set_callback(rec.cb());

    CHECK(!geo.lookup(*IpAddr::parse("8.8.8.8")).has_value());
    CHECK(!geo.lookup(*IpAddr::parse("1.1.1.1")).has_value());
    CHECK(!geo.lookup(*IpAddr::parse("8.8.8.8")).has_value());   // de-duplicated
    CHECK(!geo.lookup(*IpAddr::parse("192.168.1.1")).has_value());  // private: never sent
    REQUIRE(geo.wait_idle(3000));
    CHECK_EQ(rec.size(), size_t(3));  // includes the "fail" entry from the canned reply

    auto bodies = http.post_bodies();
    REQUIRE(bodies.size() == 1);  // one request for the whole trace
    auto sent = nlohmann::json::parse(bodies[0]);
    CHECK_EQ(sent.size(), size_t(2));
    CHECK(http.requests()[0].url.find("ip-api.com/batch") != std::string::npos);

    // Second lookup is served from the cache with no network call.
    auto g = geo.lookup(*IpAddr::parse("8.8.8.8"));
    REQUIRE(g.has_value());
    CHECK_EQ(g->city, std::string("Mountain View"));
    CHECK_EQ(http.post_bodies().size(), size_t(1));
    CHECK(geo.status().last_error.empty());
}

TEST(geo_service_auto_prefers_offline_db) {
    std::string dir = fresh_dir("geo-auto");
    make_dirs(dir);
    int rc = std::system(("cp '" + data("test-city.mmdb") + "' '" + dir + "/city.mmdb'").c_str());
    REQUIRE(rc == 0);
    FakeHttp http;
    http.on_post = [](const HttpRequest&, const std::string&) { return HttpResponse{200, kIpApiBatch, ""}; };
    Config cfg;
    cfg.geo.dir = dir;  // mode defaults to Auto
    GeoService geo(http, nullptr, cfg);
    CHECK(geo.status().offline_db);

    auto syd = geo.lookup(*IpAddr::parse("1.0.0.5"));  // in the offline database
    REQUIRE(syd.has_value());
    CHECK_EQ(syd->city, std::string("Sydney"));
    CHECK(!geo.lookup(*IpAddr::parse("8.8.8.8")).has_value());  // not in it: goes online
    REQUIRE(geo.wait_idle(3000));
    CHECK_EQ(http.post_bodies().size(), size_t(1));
    CHECK_EQ(http.post_bodies()[0], std::string("[\"8.8.8.8\"]"));
}

TEST(geo_service_offline_never_touches_network) {
    std::string dir = fresh_dir("geo-off");
    make_dirs(dir);
    int rc = std::system(("cp '" + data("test-city.mmdb") + "' '" + dir + "/city.mmdb'").c_str());
    REQUIRE(rc == 0);
    FakeHttp http;
    Config cfg;
    cfg.geo.dir = dir;
    cfg.geo.mode = GeoMode::Offline;
    GeoService geo(http, nullptr, cfg);
    auto miss = geo.lookup(*IpAddr::parse("8.8.8.8"));
    REQUIRE(miss.has_value());
    CHECK(miss->empty());
    CHECK_EQ(geo.lookup(*IpAddr::parse("1.0.0.1"))->city, std::string("Sydney"));

    // Global offline switch beats Auto mode, even with no database.
    Config c2;
    c2.geo.dir = data("nothing-here");
    c2.net.offline = true;
    geo.configure(c2);
    CHECK(!geo.lookup(*IpAddr::parse("9.9.9.9")).has_value());
    CHECK(!geo.status().online_allowed);
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    CHECK(http.requests().empty());
}

TEST(geo_service_rate_limited_reply_is_retried_later) {
    FakeHttp http;
    http.on_post = [](const HttpRequest&, const std::string&) { return HttpResponse{429, "", ""}; };
    Config cfg;
    cfg.geo.mode = GeoMode::Online;
    GeoService geo(http, nullptr, cfg);
    geo.lookup(*IpAddr::parse("8.8.8.8"));
    for (int i = 0; i < 100 && http.post_bodies().empty(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto st = geo.status();
    CHECK(st.last_error.find("rate limit") != std::string::npos);
    CHECK_EQ(st.queued, 1);  // kept for a retry, not dropped
}

TEST(geo_plausibility_from_round_trip_time) {
    auto hop = [](int ttl, const char* ip, double lat, double lon, double rtt) {
        HopView h;
        h.hop.ttl = ttl;
        h.addr = *IpAddr::parse(ip);
        h.cls = IpClass::Public;
        h.hop.stats.add_sample(rtt);
        h.geo.has_location = true;
        h.geo.lat = lat;
        h.geo.lon = lon;
        return h;
    };
    CHECK_NEAR(distance_km(-37.81, 144.96, -33.87, 151.21), 714, 10);  // Melbourne-Sydney
    // From Melbourne: a mislabelled "Perth" router at 6 ms, an anycast
    // "Montreal" edge at 6 ms, Sydney at 12 ms, real Los Angeles at 160 ms.
    std::vector<HopView> hops = {
        hop(1, "1.0.0.1", -37.81, 144.96, 3),  hop(2, "1.0.0.2", -31.95, 115.86, 6),
        hop(3, "1.0.0.3", -37.80, 144.95, 5),  hop(4, "1.0.0.4", -33.87, 151.21, 12),
        hop(5, "1.0.0.5", 45.50, -73.57, 6),   hop(6, "1.0.0.6", 34.05, -118.24, 160),
    };
    MapConfig mc;
    double lat = 0, lon = 0;
    REQUIRE(guess_home(hops, mc, lat, lon));
    CHECK_NEAR(lat, -37.81, 0.1);  // the Melbourne cluster, not Perth
    CHECK_EQ(check_geo_plausibility(hops, lat, lon), 2);
    CHECK(!hops[0].geo_suspect);
    CHECK(hops[1].geo_suspect);   // Perth at 6 ms
    CHECK(!hops[3].geo_suspect);  // Sydney is fine
    CHECK(hops[4].geo_suspect);   // Montreal at 6 ms
    CHECK(!hops[5].geo_suspect);  // LA at 160 ms is real
    // Manual home wins.
    mc.home_auto = false;
    mc.home_lat = 51.5;
    mc.home_lon = -0.1;
    REQUIRE(guess_home(hops, mc, lat, lon));
    CHECK_NEAR(lat, 51.5, 1e-9);
}
