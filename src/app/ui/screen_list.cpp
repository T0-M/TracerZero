// 02: one row per hop.
#include <algorithm>
#include <cstdio>

#include "app.hpp"

namespace tzapp {
namespace {

constexpr int kRowH = 11;
constexpr int kRows = (kContentH - 13) / kRowH;  // 11 rows under the column titles

class ListScreen : public Screen {
public:
    using Screen::Screen;

    void build(lv_obj_t* scr) override {
        const Theme& t = theme();
        const Snapshot& s = app_.snap();
        const auto& cfg = app_.cfg();
        HeaderInfo h;
        h.tab = 1;
        h.crumb = s.target.empty() ? "no trace" : s.target;
        h.right = app_.header_status();
        h.right_alert = app_.header_alert();
        build_header(scr, h);

        int y0 = kContentY + 1;
        make_label(scr, &tz_font_9, t.dim, "#", 4, y0);
        make_label(scr, &tz_font_9, t.dim, "HOST / IP", 20, y0);
        make_label(scr, &tz_font_9, t.dim, "MS", 196, y0, 16, LV_TEXT_ALIGN_RIGHT);
        make_label(scr, &tz_font_9, t.dim, "LOSS", 228, y0);
        make_label(scr, &tz_font_9, t.dim, "CC", 264, y0);
        make_label(scr, &tz_font_9, t.dim, "VT", 288, y0);

        int sel = app_.selected();
        if (sel >= 0) {
            if (sel < top_) top_ = sel;
            if (sel >= top_ + kRows) top_ = sel - kRows + 1;
        }
        top_ = std::max(0, std::min(top_, int(s.hops.size()) - kRows));

        int y = kContentY + 13;
        for (int i = top_; i < int(s.hops.size()) && i < top_ + kRows; ++i, y += kRowH) {
            const auto& hv = s.hops[size_t(i)];
            if (i == sel) make_box(scr, 0, y - 1, 320, kRowH, t.sel);
            make_label(scr, &tz_font_10, t.dim, std::to_string(hv.hop.ttl), 4, y);
            if (!hv.addr.valid()) {
                make_label(scr, &tz_font_10, t.dim, s.running && i == int(s.hops.size()) - 1 ? "…" : "* * *  no reply",
                           20, y, 170);
                if (hv.hop.stats.sent())
                    make_label(scr, &tz_font_10, rgb(tz::bucket_rgb(tz::LatencyBucket::Bad, cfg.map.palette)), "100%",
                               228, y);
                continue;
            }
            std::string host = cfg.display.show_hostnames ? hv.label() : hv.addr.str();
            make_label(scr, &tz_font_10, hv.flagged() ? t.threat : t.text, host, 20, y, 168);
            double ms = hv.hop.stats.avg();
            lv_color_t mc = latency_color(cfg, ms);
            make_box(scr, 191, y + 2, 2, 7, mc);
            make_label(scr, &tz_font_10, mc, fmt_ms(ms), 194, y, 22, LV_TEXT_ALIGN_RIGHT);
            char loss[16];
            std::snprintf(loss, sizeof(loss), "%.0f%%", hv.hop.stats.loss_pct());
            make_label(scr, &tz_font_10, hv.hop.stats.loss_pct() > 0 ? t.text : t.dim, loss, 228, y);
            make_label(scr, &tz_font_10, t.dim, hv.geo_suspect ? "any" : hv.geo.country_iso, 264, y);
            std::string vt = vt_short(hv);
            if (hv.flagged() || hv.suspicious()) {
                lv_color_t c = hv.flagged() ? t.threat : t.susp;
                make_ring(scr, 292, y + 5, 8, c, 1);
                make_label(scr, &tz_font_10, c, vt, 299, y);
            } else {
                make_label(scr, &tz_font_10, vt == "ok" ? t.good : t.dim, vt, 288, y);
            }
        }
        if (s.hops.empty()) {
            std::string msg = !s.error.empty() ? s.error
                              : s.running   ? "Tracing " + s.target + "…"
                                            : "No trace yet. Press T to start one.";
            make_label(scr, &tz_font_10, s.error.empty() ? t.dim : t.threat, msg, 10, 80, 300, LV_TEXT_ALIGN_CENTER);
        }
        build_footer(scr, {{"↑↓", "hop"}, {"↵", "details"}, {"R", "retrace"}, {"E", "export"}, {"Tab", "map"},
                           {"S", "setup"}});
    }

    bool key(const KeyEvent& e) override {
        const auto& hops = app_.snap().hops;
        int sel = app_.selected();
        int n = int(hops.size());
        if (n == 0) return app_.view_key(e);
        switch (e.key) {
            case Key::Up: app_.select(sel < 0 ? n - 1 : std::max(0, sel - 1)); return true;
            case Key::Down: app_.select(sel < 0 ? 0 : std::min(n - 1, sel + 1)); return true;
            case Key::PageUp: app_.select(std::max(0, sel - kRows)); return true;
            case Key::PageDown: app_.select(std::min(n - 1, sel + kRows)); return true;
            default: return app_.view_key(e);
        }
    }

private:
    int top_ = 0;
};

}  // namespace

std::unique_ptr<Screen> make_list_screen(App& app) { return std::make_unique<ListScreen>(app); }

}  // namespace tzapp
