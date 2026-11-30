#include "enrich/geo_sanity.hpp"

#include <cmath>

#include "net/ipclass.hpp"
#include "store/config.hpp"
#include "trace_model.hpp"

namespace tz {

namespace {
constexpr double kKmPerMsRtt = 100.0;  // ~200,000 km/s in fibre, halved for the round trip
constexpr double kSlackKm = 1000.0;    // city-level GeoIP error, home uncertainty
constexpr double kFastMs = 40.0;
constexpr double kClusterKm = 1500.0;

bool usable(const HopView& h) {
    return h.addr.valid() && h.cls == IpClass::Public && h.geo.has_location && h.hop.stats.received() > 0;
}
}  // namespace

double distance_km(double lat1, double lon1, double lat2, double lon2) {
    const double r = 6371.0, d2r = M_PI / 180.0;
    double dlat = (lat2 - lat1) * d2r, dlon = (lon2 - lon1) * d2r;
    double a = std::sin(dlat / 2) * std::sin(dlat / 2) +
               std::cos(lat1 * d2r) * std::cos(lat2 * d2r) * std::sin(dlon / 2) * std::sin(dlon / 2);
    return 2 * r * std::asin(std::min(1.0, std::sqrt(a)));
}

double max_distance_km(double min_rtt_ms) { return min_rtt_ms * kKmPerMsRtt + kSlackKm; }

bool guess_home(const std::vector<HopView>& hops, const MapConfig& cfg, double& lat, double& lon) {
    if (!cfg.home_auto) {
        lat = cfg.home_lat;
        lon = cfg.home_lon;
        return true;
    }
    std::vector<const HopView*> fast;
    for (const auto& h : hops)
        if (usable(h) && h.hop.stats.min() <= kFastMs) fast.push_back(&h);
    if (fast.empty()) {
        // Nothing nearby answered: fall back to the first located public hop.
        for (const auto& h : hops)
            if (usable(h)) {
                lat = h.geo.lat;
                lon = h.geo.lon;
                return true;
            }
        return false;
    }
    const HopView* best = nullptr;
    int best_score = -1;
    for (const auto* c : fast) {
        int score = 0;
        for (const auto* o : fast)
            if (distance_km(c->geo.lat, c->geo.lon, o->geo.lat, o->geo.lon) <= kClusterKm) ++score;
        // Ties go to the earlier hop (closest to you on the path).
        if (score > best_score) {
            best_score = score;
            best = c;
        }
    }
    lat = best->geo.lat;
    lon = best->geo.lon;
    return true;
}

int check_geo_plausibility(std::vector<HopView>& hops, double home_lat, double home_lon) {
    int marked = 0;
    for (auto& h : hops) {
        h.geo_suspect = false;
        if (!usable(h)) continue;
        double d = distance_km(home_lat, home_lon, h.geo.lat, h.geo.lon);
        if (d > max_distance_km(h.hop.stats.min())) {
            h.geo_suspect = true;
            ++marked;
        }
    }
    return marked;
}

}  // namespace tz
