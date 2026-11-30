// 01: world map with the route, latency colours and threat rings.
#include <algorithm>
#include <cmath>
#include <cstring>
#include <deque>

#include "app.hpp"
#include "net/ipclass.hpp"

namespace tzapp {
namespace {

constexpr int kMapW = 320;
constexpr int kMapH = kContentH;

uint32_t xrgb(lv_color_t c) { return 0xFF000000u | (uint32_t(c.red) << 16) | (uint32_t(c.green) << 8) | c.blue; }

class MapScreen : public Screen {
public:
    explicit MapScreen(App& app) : Screen(app) {
        buf_ = lv_draw_buf_create(kMapW, kMapH, LV_COLOR_FORMAT_XRGB8888, 0);
        base_.resize(size_t(kMapW) * kMapH);
    }
    ~MapScreen() override {
        if (buf_) lv_draw_buf_destroy(buf_);
    }

    void build(lv_obj_t* scr) override {
        const Theme& t = theme();
        const Snapshot& s = app_.snap();
        const auto& cfg = app_.cfg();

        MapPoint home;
        bool home_known = find_home(s.hops, cfg.map, home);
        layout_ = layout_route(s.hops, home_known, home);
        MapView& view = app_.map_view();
        if (app_.map_auto_fit()) view = fit_view(layout_, kMapW, kMapH);

        // Basemap, cached until the view or theme changes.
        uint32_t key_color = xrgb(t.land);
        if (!(view == base_view_) || key_color != base_color_) {
            render_basemap(base_.data(), kMapW, kMapH, view, xrgb(t.ocean), xrgb(t.land), xrgb(t.coast));
            base_view_ = view;
            base_color_ = key_color;
        }
        for (int y = 0; y < kMapH; ++y)
            std::memcpy(buf_->data + size_t(y) * buf_->header.stride, &base_[size_t(y) * kMapW], kMapW * 4);

        lv_obj_t* canvas = lv_canvas_create(scr);
        lv_obj_set_pos(canvas, 0, kContentY);
        lv_canvas_set_draw_buf(canvas, buf_);
        draw_route(canvas, view);

        HeaderInfo h;
        h.tab = 0;
        h.crumb = s.target.empty() ? "no trace" : s.target;
        h.right = app_.header_status();
        h.right_alert = app_.header_alert();
        build_header(scr, h);

        draw_legend(scr);
        draw_chip(scr);
        if (!s.hops.empty() && layout_.nodes.empty()) {
            lv_obj_t* box = make_box(scr, 40, 74, 240, 26, t.panel, 6, LV_OPA_90);
            std::string msg = cfg.net.offline || cfg.geo.mode == tz::GeoMode::Offline
                                  ? "No locations: install a GeoIP database"
                                  : s.running ? "Looking up hop locations…" : "No public hops to place on the map";
            make_label(box, &tz_font_10, t.dim, msg, 8, 6, 224, LV_TEXT_ALIGN_CENTER);
        }
        if (s.hops.empty()) {
            std::string msg = !s.error.empty() ? s.error
                              : s.running   ? "Tracing " + s.target + "…"
                                            : "No trace yet. Press T to start one.";
            lv_obj_t* box = make_box(scr, 40, 70, 240, 30, t.panel, 6, LV_OPA_90);
            make_label(box, &tz_font_10, s.error.empty() ? t.text : t.threat, msg, 8, 8, 224, LV_TEXT_ALIGN_CENTER);
        }
        build_footer(scr, {{"↑↓", "hop"}, {"+/-", "zoom"}, {"G", "fit"}, {"↵", "details"}, {"Tab", "list"},
                           {"S", "setup"}});
    }

    bool key(const KeyEvent& e) override {
        const Snapshot& s = app_.snap();
        MapView& v = app_.map_view();
        switch (e.key) {
            case Key::Up: step(-1); return true;
            case Key::Down: step(+1); return true;
            case Key::Left:
            case Key::Right:
                app_.map_auto_fit() = false;
                v.clon += (e.key == Key::Left ? -60.0 : 60.0) / v.scale;
                v = clamp_view(v, kMapW, kMapH);
                return true;
            case Key::PageUp: zoom(1.5); return true;
            case Key::PageDown: zoom(1 / 1.5); return true;
            case Key::Char:
                switch (e.ch) {
                    case '+': case '=': zoom(1.5); return true;
                    case '-': case '_': zoom(1 / 1.5); return true;
                    case 'g': case 'G': case '0': app_.map_auto_fit() = true; return true;
                    default: break;
                }
                break;
            default: break;
        }
        (void)s;
        return app_.view_key(e);
    }

private:
    void zoom(double f) {
        MapView& v = app_.map_view();
        app_.map_auto_fit() = false;
        // Zoom around the selected hop when it is on screen.
        int sel = app_.selected();
        if (sel >= 0 && sel < int(layout_.node_of_hop.size()) && layout_.node_of_hop[size_t(sel)] >= 0) {
            const auto& n = layout_.nodes[size_t(layout_.node_of_hop[size_t(sel)])];
            float x = proj_x(v, n.lon, kMapW), y = proj_y(v, n.lat, kMapH);
            if (x >= 0 && x < kMapW && y >= 0 && y < kMapH) {
                v.clon = n.lon;
                v.clat = n.lat;
            }
        }
        v = zoom_view(v, f, kMapW, kMapH);
    }

    void step(int dir) {
        const auto& hops = app_.snap().hops;
        if (hops.empty()) return;
        int i = app_.selected();
        if (i < 0) i = dir > 0 ? -1 : int(hops.size());
        for (int k = i + dir; k >= 0 && k < int(hops.size()); k += dir) {
            if (hops[size_t(k)].addr.valid()) {
                app_.select(k);
                follow(k);
                return;
            }
        }
    }

    // When zoomed in, keep the selected hop on screen.
    void follow(int hop) {
        if (app_.map_auto_fit() || hop >= int(layout_.node_of_hop.size())) return;
        int ni = layout_.node_of_hop[size_t(hop)];
        if (ni < 0) return;
        MapView& v = app_.map_view();
        const auto& n = layout_.nodes[size_t(ni)];
        float x = proj_x(v, n.lon, kMapW), y = proj_y(v, n.lat, kMapH);
        if (x < 20 || x > kMapW - 20 || y < 20 || y > kMapH - 20) {
            v.clon = n.lon;
            v.clat = n.lat;
            v = clamp_view(v, kMapW, kMapH);
        }
    }

    double rtt(int hop) const {
        const auto& h = app_.snap().hops[size_t(hop)];
        return h.hop.stats.received() ? h.hop.stats.avg() : -1;
    }

    void draw_route(lv_obj_t* canvas, const MapView& v) {
        const Theme& t = theme();
        const auto& cfg = app_.cfg();
        const auto& hops = app_.snap().hops;
        lv_layer_t layer;
        lv_canvas_init_layer(canvas, &layer);

        // Draw at the copy of each longitude closest to the view centre.
        auto px = [&](const RouteNode& n, float& x, float& y) {
            double lon = n.lon;
            while (lon - v.clon > 180) lon -= 360;
            while (lon - v.clon < -180) lon += 360;
            x = proj_x(v, lon, kMapW);
            y = proj_y(v, n.lat, kMapH);
        };
        // Segments are shifted together with their start node.
        double prev_ms = -1;
        for (size_t i = 1; i < layout_.nodes.size(); ++i) {
            const auto& a = layout_.nodes[i - 1];
            const auto& b = layout_.nodes[i];
            double ms = rtt(b.hop);
            double pm = rtt(a.hop);
            if (pm >= 0) prev_ms = pm;
            if (b.stacked) continue;
            float ax, ay;
            px(a, ax, ay);
            float bx = ax + float((b.lon - a.lon) * v.scale), by = ay + float((a.lat - b.lat) * v.scale);
            lv_draw_line_dsc_t d;
            lv_draw_line_dsc_init(&d);
            auto bucket = segment_bucket(ms, prev_ms, cfg.map.delta_mode, cfg.map.thresholds);
            d.color = bucket == tz::LatencyBucket::Unknown ? t.dim : rgb(tz::bucket_rgb(bucket, cfg.map.palette));
            d.width = 2;
            d.round_start = d.round_end = 1;
            if (b.gap_before || b.kind == NodeKind::Interpolated) {
                // LVGL only dashes straight lines, so split it by hand.
                d.round_start = d.round_end = 0;
                float len = std::hypot(bx - ax, by - ay);
                int dashes = std::max(1, int(len / 7));
                for (int k = 0; k < dashes; ++k) {
                    float f0 = float(k) / dashes, f1 = f0 + 4.0f / std::max(len, 4.0f);
                    if (f1 > 1) f1 = 1;
                    d.p1.x = ax + (bx - ax) * f0;
                    d.p1.y = ay + (by - ay) * f0;
                    d.p2.x = ax + (bx - ax) * f1;
                    d.p2.y = ay + (by - ay) * f1;
                    lv_draw_line(&layer, &d);
                }
                continue;
            }
            d.p1.x = ax;
            d.p1.y = ay;
            d.p2.x = bx;
            d.p2.y = by;
            lv_draw_line(&layer, &d);
        }

        // City labels (skipping repeats and overlaps).
        labels_.clear();
        std::vector<lv_area_t> used;
        for (const auto& n : layout_.nodes) {  // keep labels off the markers
            float x, y;
            px(n, x, y);
            used.push_back({int32_t(x) - 4, int32_t(y) - 4, int32_t(x) + 4, int32_t(y) + 4});
        }
        std::string last_city;
        if (cfg.map.labels) {
            for (const auto& n : layout_.nodes) {
                const auto& h = hops[size_t(n.hop)];
                if (n.kind != NodeKind::Located || h.geo.city.empty() || h.geo.city == last_city) continue;
                last_city = h.geo.city;
                float x, y;
                px(n, x, y);
                lv_point_t sz;
                lv_text_get_size(&sz, h.geo.city.c_str(), &tz_font_9, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
                // Try above-right, above-left, below-right, below-left.
                const int32_t ix = int32_t(x), iy = int32_t(y);
                const int32_t cand[4][2] = {{ix + 5, iy - 15}, {ix - 5 - sz.x, iy - 15}, {ix + 5, iy + 5},
                                            {ix - 5 - sz.x, iy + 5}};
                lv_area_t a{};
                bool placed = false;
                for (const auto& c : cand) {
                    a = {c[0], c[1], c[0] + sz.x, c[1] + sz.y};
                    bool clash = a.x1 < 1 || a.x2 > kMapW - 1 || a.y1 < 1 || a.y2 > kMapH - 1;
                    for (const auto& u : used)
                        if (!(a.x2 < u.x1 || a.x1 > u.x2 || a.y2 < u.y1 || a.y1 > u.y2)) clash = true;
                    if (!clash) {
                        placed = true;
                        break;
                    }
                }
                if (!placed) continue;
                used.push_back(a);
                labels_.push_back(h.geo.city);
                lv_draw_label_dsc_t ld;
                lv_draw_label_dsc_init(&ld);
                ld.font = &tz_font_9;
                ld.color = t.dim;
                ld.text = labels_.back().c_str();
                lv_draw_label(&layer, &ld, &a);
            }
        }

        // Markers and rings.
        int sel = app_.selected();
        for (const auto& n : layout_.nodes) {
            const auto& h = hops[size_t(n.hop)];
            float x, y;
            px(n, x, y);
            if (h.flagged() || h.suspicious()) ring(layer, x, y, 6, h.flagged() ? t.threat : t.susp, 2);
            if (n.stacked && n.hop != sel) continue;
            if (n.kind == NodeKind::Interpolated) {
                ring(layer, x, y, 2.5f, t.text, 1);
            } else {
                lv_draw_rect_dsc_t r;
                lv_draw_rect_dsc_init(&r);
                r.bg_color = rgb(0xFFFFFF);
                r.radius = LV_RADIUS_CIRCLE;
                lv_area_t a = {int32_t(x) - 2, int32_t(y) - 2, int32_t(x) + 2, int32_t(y) + 2};
                lv_draw_rect(&layer, &r, &a);
            }
            if (n.hop == sel) ring(layer, x, y, 9, t.accent, 2);
        }
        lv_canvas_finish_layer(canvas, &layer);
    }

    static void ring(lv_layer_t& layer, float x, float y, float r, lv_color_t c, int w) {
        lv_draw_arc_dsc_t a;
        lv_draw_arc_dsc_init(&a);
        a.center.x = int32_t(std::lround(x));
        a.center.y = int32_t(std::lround(y));
        a.radius = uint16_t(std::lround(r));
        a.start_angle = 0;
        a.end_angle = 360;
        a.width = w;
        a.color = c;
        lv_draw_arc(&layer, &a);
    }

    void draw_legend(lv_obj_t* scr) {
        const Theme& t = theme();
        const auto& cfg = app_.cfg();
        lv_obj_t* box = make_box(scr, 3, kContentY + 3, 62, 50, t.bg, 4, LV_OPA_80);
        const auto& th = cfg.map.thresholds.ms;
        std::string pre = cfg.map.delta_mode ? "+" : "<";
        std::string rows[4] = {pre + fmt_ms(th[0]) + " ms", pre + fmt_ms(th[1]) + " ms", pre + fmt_ms(th[2]) + " ms",
                               (cfg.map.delta_mode ? "+" : "") + fmt_ms(th[2]) + "+ ms"};
        for (int i = 0; i < 4; ++i) {
            auto c = rgb(tz::bucket_rgb(tz::LatencyBucket(i), cfg.map.palette));
            make_box(box, 4, 6 + i * 11, 12, 2, c);
            make_label(box, &tz_font_9, t.text, rows[i], 20, 1 + i * 11);
        }
    }

    void draw_chip(lv_obj_t* scr) {
        const Theme& t = theme();
        const auto& hops = app_.snap().hops;
        int sel = app_.selected();
        if (sel < 0 || sel >= int(hops.size())) return;
        const auto& h = hops[size_t(sel)];
        lv_obj_t* box = make_box(scr, 160, kContentY + kContentH - 34, 157, 31, t.panel, 4, LV_OPA_90);
        set_border(box, h.flagged() ? t.threat : h.suspicious() ? t.susp : t.panel2, 1);
        std::string id = "#" + std::to_string(h.hop.ttl) + "  " + (h.addr.valid() ? h.addr.str() : "* * *");
        make_label(box, &tz_font_11, t.text, id, 5, 2, 104);
        double ms = h.hop.stats.received() ? h.hop.stats.avg() : -1;
        make_label(box, &tz_font_11, latency_color(app_.cfg(), ms), ms >= 0 ? fmt_ms(ms) + " ms" : "no reply",
                   100, 2, 52, LV_TEXT_ALIGN_RIGHT);
        make_label(box, &tz_font_9, t.dim, h.addr.valid() ? place_line(h) : "no reply", 5, 17, 80);
        std::string vt;
        lv_color_t vc = t.dim;
        const auto& v = (h.vt_ip && (h.vt_ip->flagged() || !h.vt_domain)) ? h.vt_ip : h.vt_domain;
        if (v && v->engines() > 0) {
            if (h.flagged()) {
                vt = "VT " + std::to_string(v->malicious) + "/" + std::to_string(v->engines()) + " flag";
                vc = t.threat;
            } else if (h.suspicious()) {
                vt = "VT " + std::to_string(v->suspicious) + " suspicious";
                vc = t.susp;
            } else {
                vt = "VT clean";
                vc = t.good;
            }
        }
        if (!vt.empty()) make_label(box, &tz_font_10, vc, vt, 84, 16, 68, LV_TEXT_ALIGN_RIGHT);
    }

    lv_draw_buf_t* buf_ = nullptr;
    std::vector<uint32_t> base_;
    MapView base_view_{999, 999, 0};
    uint32_t base_color_ = 0;
    RouteLayout layout_;
    std::deque<std::string> labels_;
};

}  // namespace

std::unique_ptr<Screen> make_map_screen(App& app) { return std::make_unique<MapScreen>(app); }

}  // namespace tzapp
