#include <vector>

#include "enrich/geo_sanity.hpp"
#include "map_render.hpp"
#include "tz_test.hpp"

using namespace tzapp;
using namespace tz;

namespace {
HopView located(int ttl, const char* ip, double lat, double lon, double rtt = -1) {
    HopView h;
    h.hop.ttl = ttl;
    h.addr = *IpAddr::parse(ip);
    h.hop.stats.add_sample(rtt > 0 ? rtt : 10.0 * ttl);
    h.cls = IpClass::Public;
    h.geo.has_location = true;
    h.geo.lat = lat;
    h.geo.lon = lon;
    return h;
}
HopView silent(int ttl) {
    HopView h;
    h.hop.ttl = ttl;
    h.hop.stats.add_loss();
    return h;
}
}  // namespace

TEST(map_layout_home_gap_and_interpolation) {
    std::vector<HopView> hops;
    HopView router = located(1, "192.168.1.1", 0, 0);
    router.cls = IpClass::Private;
    router.geo = {};
    hops.push_back(router);
    hops.push_back(located(2, "203.0.113.1", -37.8, 145.0));
    hops.push_back(silent(3));
    HopView unknown = located(4, "203.0.113.2", 0, 0);
    unknown.geo = {};
    hops.push_back(unknown);
    hops.push_back(located(5, "203.0.113.3", 34.0, -118.0, 160));

    MapConfig mc;
    MapPoint home;
    REQUIRE(find_home(hops, mc, home));
    CHECK_NEAR(home.lat, -37.8, 1e-9);
    auto r = layout_route(hops, true, home);
    REQUIRE(r.nodes.size() == 4);
    CHECK(r.nodes[0].kind == NodeKind::Home);
    CHECK(r.nodes[1].stacked);  // same place as the home router
    CHECK(r.node_of_hop[2] == -1);
    CHECK(r.nodes[2].kind == NodeKind::Interpolated);
    CHECK(r.nodes[2].gap_before);
    // Melbourne -> LA crosses the antimeridian: longitudes are unwrapped.
    CHECK(r.nodes[3].lon > 180);
    CHECK_NEAR(r.nodes[3].lon, 242.0, 1e-9);
    // Interpolated halfway (by hop count) along the unwrapped path.
    CHECK(r.nodes[2].lon > 145 && r.nodes[2].lon < 242);

    MapView v = fit_view(r, 320, 142);
    CHECK(v.clon > 145 && v.clon < 242);  // Pacific-centred
    CHECK(v.scale > kMinScale);
    mc.home_auto = false;
    mc.home_lat = 1;
    mc.home_lon = 2;
    REQUIRE(find_home(hops, mc, home));
    CHECK_NEAR(home.lon, 2, 1e-9);
}

TEST(map_view_clamps) {
    MapView v;
    v.scale = 0.1;
    v = clamp_view(v, 320, 142);
    CHECK_NEAR(v.scale, kMinScale, 1e-9);
    v.scale = 50;
    v.clat = 89;
    v = clamp_view(v, 320, 142);
    CHECK(v.clat + 142 / (2 * v.scale) <= 90 + 1e-9);
    RouteLayout empty;
    MapView w = fit_view(empty, 320, 142);
    CHECK_NEAR(w.scale, kMinScale, 1e-9);
}

TEST(map_basemap_has_land_and_sea) {
    std::vector<uint32_t> px(320 * 142);
    MapView v;
    render_basemap(px.data(), 320, 142, v, 1, 2, 3);
    size_t land = 0;
    for (auto p : px) land += p == 2;
    // Roughly 30% of the visible world is land.
    CHECK(land > px.size() / 6);
    CHECK(land < px.size() / 2);
    // Zoomed into London at 50m detail: still both.
    v.clon = -0.12;
    v.clat = 51.5;
    v.scale = 40;
    render_basemap(px.data(), 320, 142, v, 1, 2, 3);
    land = 0;
    size_t sea = 0;
    for (auto p : px) {
        land += p == 2;
        sea += p == 1;
    }
    CHECK(land > 1000);
    CHECK(sea > 1000);
}

TEST(map_anycast_hop_is_not_drawn_far_away) {
    // A CDN edge in Melbourne listed as Montreal because of anycast.
    std::vector<HopView> hops = {located(1, "203.0.113.1", -37.8, 145.0, 3),
                                 located(2, "203.0.113.2", 45.5, -73.6, 6),
                                 located(3, "203.0.113.3", -37.8, 145.0, 7)};
    MapConfig mc;
    MapPoint home;
    REQUIRE(find_home(hops, mc, home));
    check_geo_plausibility(hops, home.lat, home.lon);
    CHECK(hops[1].geo_suspect);
    auto r = layout_route(hops, true, home);
    REQUIRE(r.nodes.size() == 3);
    CHECK(r.nodes[1].kind == NodeKind::Interpolated);
    CHECK_NEAR(r.nodes[1].lat, -37.8, 1e-9);
}
