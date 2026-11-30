#include <cstdlib>
#include <fstream>

#include "enrich/geodb.hpp"
#include "enrich/geoip_updater.hpp"
#include "fake_http.hpp"
#include "store/fsutil.hpp"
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
