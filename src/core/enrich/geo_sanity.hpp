#pragma once
// Latency sanity check for hop locations.
//
// GeoIP databases store one place per address, usually where the network
// is registered. CDNs (Cloudflare, Google, Fastly, Akamai, Imperva ...)
// announce the same "anycast" address from dozens of cities, so a router
// answering in 6 ms from Melbourne can be listed as Montreal. Light in fibre
// covers roughly 100 km per millisecond of round trip, so a hop that answers
// faster than its listed location allows is marked as suspect and the map
// places it between its neighbours instead.
#include <vector>

namespace tz {

struct HopView;
struct MapConfig;

double distance_km(double lat1, double lon1, double lat2, double lon2);

// Furthest a hop can be (km) given its fastest round trip.
double max_distance_km(double min_rtt_ms);

// Where the trace starts. Manual home from config, otherwise the location
// most of the fast (< 40 ms) public hops agree on, so one mislabelled
// router near you can't move "home" across the country.
bool guess_home(const std::vector<HopView>& hops, const MapConfig& cfg, double& lat, double& lon);

// Sets HopView::geo_suspect on hops whose location is too far from home
// for their round-trip time. Returns how many were marked.
int check_geo_plausibility(std::vector<HopView>& hops, double home_lat, double home_lon);

}  // namespace tz
