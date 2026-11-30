#pragma once
// World map maths and the basemap rasteriser. No LVGL objects here: the
// basemap is drawn straight into a 32-bit pixel buffer that the map screen
// shows on a canvas, then the route is drawn on top with LVGL.
#include <cstdint>
#include <vector>

#include "trace_model.hpp"

namespace tzapp {

// Equirectangular view: centre in degrees, scale in pixels per degree.
struct MapView {
    double clon = 0, clat = 15, scale = 320.0 / 360.0;
    bool operator==(const MapView& o) const {
        return clon == o.clon && clat == o.clat && scale == o.scale;
    }
};

constexpr double kMinScale = 320.0 / 360.0;  // whole world across the screen
constexpr double kMaxScale = 400.0;          // about 300 m per pixel

struct MapPoint {
    double lon = 0, lat = 0;
};

enum class NodeKind : uint8_t { Located, Home, Interpolated };

struct RouteNode {
    int hop = 0;          // index into the hop list
    NodeKind kind = NodeKind::Located;
    double lon = 0, lat = 0;  // lon is unwrapped (may be outside -180..180)
    bool gap_before = false;  // silent hops between this node and the previous one
    bool stacked = false;     // same place as the previous node (no extra marker)
};

struct RouteLayout {
    std::vector<RouteNode> nodes;
    std::vector<int> node_of_hop;  // hop index -> node index, or -1
    bool has_home = false;
    MapPoint home;
};

// Places every hop: GeoIP location, the home location for private/CGNAT
// hops, or between its neighbours when nothing is known. Longitudes are
// unwrapped along the route so a trans-Pacific path stays continuous.
RouteLayout layout_route(const std::vector<tz::HopView>& hops, bool home_known, MapPoint home);

// The home location: manual from config, else the first public hop with a
// location (that is usually the ISP's city).
bool find_home(const std::vector<tz::HopView>& hops, const tz::MapConfig& cfg, MapPoint& out);

// A view that fits all nodes with some padding (whole world if none).
MapView fit_view(const RouteLayout& r, int w, int h);
MapView clamp_view(MapView v, int w, int h);
MapView zoom_view(MapView v, double factor, int w, int h);

inline float proj_x(const MapView& v, double lon, int w) { return float((lon - v.clon) * v.scale + w / 2.0); }
inline float proj_y(const MapView& v, double lat, int h) { return float((v.clat - lat) * v.scale + h / 2.0); }

// Draws the ocean and land (110m or 50m detail picked from the scale).
void render_basemap(uint32_t* px, int w, int h, const MapView& v, uint32_t ocean, uint32_t land,
                    uint32_t coast, int detail /* 0 auto, 1 low, 2 high */ = 0);

}  // namespace tzapp
