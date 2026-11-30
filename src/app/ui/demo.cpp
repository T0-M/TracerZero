// Sample data for --demo and the Store screenshots. Documentation IP
// ranges (RFC 5737) and fictional hostnames only.
#include <ctime>

#include "app.hpp"

namespace tzapp {

using namespace tz;

namespace {

HopView hop(int ttl, const char* ip, const char* host, std::initializer_list<double> rtts, int lost, IpClass cls,
            const char* city, const char* region, const char* cc, double lat, double lon, uint32_t asn,
            const char* org) {
    HopView h;
    h.hop.ttl = ttl;
    if (ip) {
        h.addr = *IpAddr::parse(ip);
        h.hop.addrs.push_back({h.addr, {}});
        for (double r : rtts) h.hop.stats.add_sample(r);
    }
    for (int i = 0; i < lost; ++i) h.hop.stats.add_loss();
    h.cls = cls;
    if (host) h.hostname = host;
    if (city) {
        h.geo.city = city;
        h.geo.region = region;
        h.geo.country_iso = cc;
        h.geo.has_location = true;
        h.geo.lat = lat;
        h.geo.lon = lon;
    }
    h.geo.asn = asn;
    if (org) h.geo.as_org = org;
    return h;
}

VtVerdict verdict(VtVerdict::Status s, const char* key, int mal, int sus, int harmless, int und) {
    VtVerdict v;
    v.status = s;
    v.key = key;
    v.malicious = mal;
    v.suspicious = sus;
    v.harmless = harmless;
    v.undetected = und;
    v.fetched_at = std::time(nullptr) - 120;
    return v;
}

}  // namespace

Snapshot demo_snapshot() {
    Snapshot s;
    s.target = "example.com";
    s.destination = *IpAddr::parse("198.51.100.80");
    s.protocol = "icmp";
    s.interface = "wlan0";
    s.started = true;
    s.started_at = std::time(nullptr) - 30;
    const auto P = IpClass::Public;
    s.hops = {
        hop(1, "192.168.1.1", "router.lan", {1.8, 2.1, 2.0}, 0, IpClass::Private, nullptr, "", "", 0, 0, 0, nullptr),
        hop(2, "100.64.0.1", "cgnat.example-isp.net", {8.7, 9.2, 9.0}, 0, IpClass::Cgnat, nullptr, "", "", 0, 0, 0,
            nullptr),
        hop(3, "203.0.113.9", "core1.mel.example-isp.net", {10.1, 9.8, 10.4}, 0, P, "Melbourne", "Victoria", "AU",
            -37.81, 144.96, 64496, "Example ISP Pty Ltd"),
        hop(4, "203.0.113.41", "core2.syd.example-isp.net", {21.0, 20.6, 21.9}, 0, P, "Sydney", "New South Wales", "AU",
            -33.87, 151.21, 64496, "Example ISP Pty Ltd"),
        hop(5, nullptr, nullptr, {}, 3, IpClass::Reserved, nullptr, "", "", 0, 0, 0, nullptr),
        hop(6, "198.51.100.6", "xe-0.lax.transit.example", {157.2, 158.4, 158.9}, 0, P, "Los Angeles", "California",
            "US", 34.05, -118.24, 64497, "Example Transit Inc"),
        hop(7, "198.51.100.17", "ae3.sjc.transit.example", {164.2, 166.0}, 1, P, "San Jose", "California", "US", 37.34,
            -121.89, 64497, "Example Transit Inc"),
        hop(8, "192.0.2.77", "edge.chi.shadyhost.example", {204.1, 211.3, 223.0}, 0, P, "Chicago", "Illinois", "US",
            41.88, -87.63, 64500, "Shady Hosting LLC"),
        hop(9, "198.51.100.33", "ae1.iad.cdn.example", {227.4, 228.6, 228.1}, 0, P, "Ashburn", "Virginia", "US", 39.04,
            -77.49, 64501, "Example CDN"),
        hop(10, "198.51.100.80", "example.com", {291.5, 292.8, 292.0}, 0, P, "London", "England", "GB", 51.51, -0.13,
            64502, "Example Hosting Ltd"),
    };
    s.hops[9].hop.is_destination = true;
    for (int i : {2, 3, 5, 6, 8}) s.hops[size_t(i)].vt_ip = verdict(VtVerdict::Clean, "", 0, 0, 70, 24);
    s.hops[7].vt_ip = verdict(VtVerdict::Malicious, "192.0.2.77", 7, 2, 62, 23);
    s.hops[9].vt_ip = verdict(VtVerdict::Suspicious, "198.51.100.80", 0, 1, 70, 23);
    return s;
}

void demo_recents(Cache& cache, int64_t now) {
    cache.add_recent({"bbc.co.uk", 16, 291, now - 3 * 86400});
    cache.add_recent({"github.com", 13, 182, now - 86400 - 3600});
    cache.add_recent({"1.1.1.1", 8, 14, now - 1800});
}

}  // namespace tzapp
