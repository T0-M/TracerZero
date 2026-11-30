#include "map_render.hpp"

#include <algorithm>
#include <cmath>

#include "basemap.h"
#include "net/ipclass.hpp"

namespace tzapp {

using tz::HopView;

bool find_home(const std::vector<HopView>& hops, const tz::MapConfig& cfg, MapPoint& out) {
    if (!cfg.home_auto) {
        out = {cfg.home_lon, cfg.home_lat};
        return true;
    }
    for (const auto& h : hops) {
        if (h.addr.valid() && h.cls == tz::IpClass::Public && h.geo.has_location) {
            out = {h.geo.lon, h.geo.lat};
            return true;
        }
    }
    return false;
}

RouteLayout layout_route(const std::vector<HopView>& hops, bool home_known, MapPoint home) {
    RouteLayout r;
    r.has_home = home_known;
    r.home = home;
    const int n = int(hops.size());
    r.node_of_hop.assign(n, -1);

    struct Slot {
        bool placed = false, responded = false;
        NodeKind kind = NodeKind::Located;
        double lon = 0, lat = 0;
    };
    std::vector<Slot> s(n);
    for (int i = 0; i < n; ++i) {
        const auto& h = hops[i];
        s[i].responded = h.hop.responded() && h.addr.valid();
        if (!s[i].responded) continue;
        if (tz::is_local_scope(h.cls)) {
            if (home_known) s[i] = {true, true, NodeKind::Home, home.lon, home.lat};
        } else if (h.geo.has_location) {
            s[i] = {true, true, NodeKind::Located, h.geo.lon, h.geo.lat};
        }
    }
    // Responding hops with no location sit between their placed neighbours.
    for (int i = 0; i < n; ++i) {
        if (!s[i].responded || s[i].placed) continue;
        int a = i - 1, b = i + 1;
        while (a >= 0 && !(s[a].placed && s[a].kind != NodeKind::Interpolated)) --a;
        while (b < n && !(s[b].placed && s[b].kind != NodeKind::Interpolated)) ++b;
        if (a < 0 && b >= n) continue;
        Slot& t = s[i];
        t.placed = true;
        t.kind = NodeKind::Interpolated;
        if (a < 0) {
            t.lon = s[b].lon;
            t.lat = s[b].lat;
        } else if (b >= n) {
            t.lon = s[a].lon;
            t.lat = s[a].lat;
        } else {
            double f = double(i - a) / double(b - a);
            double dl = s[b].lon - s[a].lon;
            if (dl > 180) dl -= 360;
            if (dl < -180) dl += 360;
            t.lon = s[a].lon + dl * f;
            t.lat = s[a].lat + (s[b].lat - s[a].lat) * f;
        }
    }
    bool gap = false;
    for (int i = 0; i < n; ++i) {
        if (!s[i].placed) {
            if (!hops[i].hop.responded()) gap = true;
            continue;
        }
        RouteNode node;
        node.hop = i;
        node.kind = s[i].kind;
        node.lat = s[i].lat;
        node.lon = s[i].lon;
        if (!r.nodes.empty()) {
            const RouteNode& p = r.nodes.back();
            while (node.lon - p.lon > 180) node.lon -= 360;
            while (node.lon - p.lon < -180) node.lon += 360;
            node.stacked = std::fabs(node.lon - p.lon) < 1e-6 && std::fabs(node.lat - p.lat) < 1e-6;
            node.gap_before = gap;
        }
        gap = false;
        r.node_of_hop[i] = int(r.nodes.size());
        r.nodes.push_back(node);
    }
    return r;
}

MapView clamp_view(MapView v, int w, int h) {
    v.scale = std::clamp(v.scale, kMinScale, kMaxScale);
    const double half_h = h / (2.0 * v.scale);
    if (half_h >= 90) v.clat = 0;
    else v.clat = std::clamp(v.clat, -90 + half_h, 90 - half_h);
    // Keep the centre near the route's longitudes but within one wrap.
    while (v.clon > 540) v.clon -= 360;
    while (v.clon < -540) v.clon += 360;
    (void)w;
    return v;
}

MapView fit_view(const RouteLayout& r, int w, int h) {
    MapView v;
    if (r.nodes.empty()) return clamp_view(v, w, h);
    double lo_x = 1e9, hi_x = -1e9, lo_y = 1e9, hi_y = -1e9;
    for (const auto& n : r.nodes) {
        lo_x = std::min(lo_x, n.lon);
        hi_x = std::max(hi_x, n.lon);
        lo_y = std::min(lo_y, n.lat);
        hi_y = std::max(hi_y, n.lat);
    }
    // At least ~4 degrees across so a local route still shows some context.
    double dx = std::max(hi_x - lo_x, 4.0), dy = std::max(hi_y - lo_y, 2.0);
    const double pad = 0.78;  // leave room for markers, labels and the legend
    v.scale = std::min(w * pad / dx, h * pad / dy);
    v.clon = (lo_x + hi_x) / 2;
    v.clat = (lo_y + hi_y) / 2;
    return clamp_view(v, w, h);
}

MapView zoom_view(MapView v, double factor, int w, int h) {
    v.scale *= factor;
    return clamp_view(v, w, h);
}

namespace {

struct Edge {
    float x0, y0, x1, y1;
};

void fill_polygon(uint32_t* px, int w, int h, const std::vector<Edge>& edges, float ymin, float ymax,
                  uint32_t color, std::vector<float>& xs) {
    int y0 = std::max(0, int(std::ceil(ymin - 0.5f)));
    int y1 = std::min(h - 1, int(std::floor(ymax - 0.5f)));
    for (int y = y0; y <= y1; ++y) {
        const float sy = y + 0.5f;
        xs.clear();
        for (const auto& e : edges) {
            if ((e.y0 <= sy && e.y1 > sy) || (e.y1 <= sy && e.y0 > sy)) {
                xs.push_back(e.x0 + (sy - e.y0) * (e.x1 - e.x0) / (e.y1 - e.y0));
            }
        }
        if (xs.size() < 2) continue;
        std::sort(xs.begin(), xs.end());
        uint32_t* row = px + size_t(y) * w;
        for (size_t k = 0; k + 1 < xs.size(); k += 2) {
            int a = std::max(0, int(std::ceil(xs[k] - 0.5f)));
            int b = std::min(w - 1, int(std::floor(xs[k + 1] - 0.5f)));
            for (int x = a; x <= b; ++x) row[x] = color;
        }
    }
}

void plot_line(uint32_t* px, int w, int h, float fx0, float fy0, float fx1, float fy1, uint32_t c) {
    int x0 = int(std::floor(fx0)), y0 = int(std::floor(fy0));
    int x1 = int(std::floor(fx1)), y1 = int(std::floor(fy1));
    if ((x0 < 0 && x1 < 0) || (y0 < 0 && y1 < 0) || (x0 >= w && x1 >= w) || (y0 >= h && y1 >= h)) return;
    int dx = std::abs(x1 - x0), sx = x0 < x1 ? 1 : -1;
    int dy = -std::abs(y1 - y0), sy = y0 < y1 ? 1 : -1;
    int err = dx + dy;
    for (int guard = 0; guard < 4096; ++guard) {
        if (x0 >= 0 && x0 < w && y0 >= 0 && y0 < h) px[size_t(y0) * w + x0] = c;
        if (x0 == x1 && y0 == y1) break;
        int e2 = 2 * err;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
    }
}

}  // namespace

void render_basemap(uint32_t* px, int w, int h, const MapView& v, uint32_t ocean, uint32_t land,
                    uint32_t coast, int detail) {
    std::fill(px, px + size_t(w) * h, ocean);
    const bool high = detail == 2 || (detail == 0 && v.scale >= 3.0);
    const tz_basemap& bm = high ? tz_basemap_50m : tz_basemap_110m;

    const double left = v.clon - w / (2 * v.scale), right = v.clon + w / (2 * v.scale);
    const double top = v.clat + h / (2 * v.scale), bottom = v.clat - h / (2 * v.scale);

    std::vector<Edge> edges;
    std::vector<float> xs;
    std::vector<std::pair<uint32_t, double>> outlines;  // (ring, offset) to stroke
    uint32_t i = 0;
    while (i < bm.ring_count) {
        uint32_t j = i + 1;  // rings [i, j) make one polygon
        while (j < bm.ring_count && !bm.rings[j].starts_polygon) ++j;
        const auto& outer = bm.rings[i];
        if (outer.max_lat / 100.0 < bottom || outer.min_lat / 100.0 > top) {
            i = j;
            continue;
        }
        for (double off : {-360.0, 0.0, 360.0}) {
            if (outer.max_lon / 100.0 + off < left || outer.min_lon / 100.0 + off > right) continue;
            edges.clear();
            float ymin = 1e9f, ymax = -1e9f;
            for (uint32_t k = i; k < j; ++k) {
                const auto& r = bm.rings[k];
                const int16_t* p = bm.pts + size_t(r.first) * 2;
                float px0 = proj_x(v, p[(r.count - 1) * 2] / 100.0 + off, w);
                float py0 = proj_y(v, p[(r.count - 1) * 2 + 1] / 100.0, h);
                for (uint32_t q = 0; q < r.count; ++q) {
                    float px1 = proj_x(v, p[q * 2] / 100.0 + off, w);
                    float py1 = proj_y(v, p[q * 2 + 1] / 100.0, h);
                    if (py0 != py1) edges.push_back({px0, py0, px1, py1});
                    ymin = std::min(ymin, py1);
                    ymax = std::max(ymax, py1);
                    px0 = px1;
                    py0 = py1;
                }
                outlines.emplace_back(k, off);
            }
            fill_polygon(px, w, h, edges, ymin, ymax, land, xs);
        }
        i = j;
    }
    // Coastlines only once zoomed in a little; at world scale they are noise.
    if (v.scale >= 1.5) {
        for (const auto& [k, off] : outlines) {
            const auto& r = bm.rings[k];
            const int16_t* p = bm.pts + size_t(r.first) * 2;
            float x0 = proj_x(v, p[(r.count - 1) * 2] / 100.0 + off, w);
            float y0 = proj_y(v, p[(r.count - 1) * 2 + 1] / 100.0, h);
            for (uint32_t q = 0; q < r.count; ++q) {
                float x1 = proj_x(v, p[q * 2] / 100.0 + off, w);
                float y1 = proj_y(v, p[q * 2 + 1] / 100.0, h);
                plot_line(px, w, h, x0, y0, x1, y1, coast);
                x0 = x1;
                y0 = y1;
            }
        }
    }
}

}  // namespace tzapp
