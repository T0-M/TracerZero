// 05: download, update and delete the optional offline GeoIP databases.
#include <algorithm>
#include <cstdio>

#include "app.hpp"

namespace tzapp {
namespace {

using tz::GeoKind;

const GeoKind kKinds[3] = {GeoKind::City, GeoKind::Asn, GeoKind::Country};
const char* kNames[3] = {"City", "ASN", "Country"};
const char* kApprox[3] = {"about 130 MB", "about 9 MB", "about 7 MB"};

std::string mb(uint64_t bytes) {
    char b[32];
    std::snprintf(b, sizeof(b), "%.0f MB", double(bytes) / (1024.0 * 1024.0));
    return b;
}

class GeoIpScreen : public Screen {
public:
    using Screen::Screen;

    void enter() override { confirm_delete_ = -1; }
    bool animating() const override { return app_.geoip_jobs().busy(); }

    void build(lv_obj_t* scr) override {
        const Theme& t = theme();
        auto& g = app_.cfg().geo;
        HeaderInfo h;
        h.title = "SETTINGS";
        h.crumb = "GeoIP data";
        build_header(scr, h);

        make_label(scr, &tz_font_10, t.dim, "Source", 6, kContentY + 4);
        bool dbip = g.source == tz::GeoSource::DbIp;
        make_label(scr, &tz_font_10, t.text,
                   dbip ? "DB-IP Lite (free, no account)  ‹ MaxMind ›" : "MaxMind GeoLite2 (your key)  ‹ DB-IP ›", 70,
                   kContentY + 4, 246);

        auto js = app_.geoip_jobs().state();
        const std::string dir = app_.cfg().geo_dir();
        bool city_installed = false;
        for (int i = 0; i < 3; ++i) {
            int y = kContentY + 20 + i * 31;
            bool sel = i == sel_;
            lv_obj_t* card = make_box(scr, 4, y, 312, 28, sel ? t.panel2 : t.panel, 4);
            if (sel) set_border(card, t.accent, 1);
            make_label(card, &tz_font_12b, t.text, kNames[i], 6, 2);

            tz::GeoDbStatus st;
            if (app_.demo()) {
                st.installed = i == 0;
                st.version = "2026-11";
                st.size = i == 0 ? 137363456 : 9437184;
            } else {
                st = tz::geoip_status(dir, kKinds[i]);
            }
            if (i == 0) city_installed = st.installed;
            std::string meta = st.installed ? (st.version.empty() ? "installed" : st.version) + " · " + mb(st.size)
                                            : std::string("— · ") + kApprox[i];
            make_label(card, &tz_font_10, t.dim, meta, 70, 3, 150);

            bool active = js.active && js.kind == kKinds[i];
            bool queued = false;
            for (auto q : js.queued) queued |= q == kKinds[i];
            double pct = js.total ? 100.0 * double(js.done) / double(js.total) : 0;
            if (app_.demo() && i == 1) {
                active = true;
                pct = 63;
            }
            std::string status;
            lv_color_t sc = t.dim;
            if (active) {
                status = "downloading";
                sc = t.accent;
            } else if (queued) {
                status = "queued";
            } else if (confirm_delete_ == i) {
                status = "press ⌫ again to delete";
                sc = t.threat;
            } else if (st.installed) {
                status = "installed";
                sc = t.good;
            } else if (i == 2 && city_installed) {
                status = "not needed";
            } else {
                status = "not installed";
            }
            make_label(card, &tz_font_10, sc, status, 180, 3, 126, LV_TEXT_ALIGN_RIGHT);
            if (active) {
                make_box(card, 6, 19, 260, 5, t.bg, 2);
                make_box(card, 6, 19, std::max(2, int(260 * pct / 100)), 5, t.accent, 2);
                char p[16];
                std::snprintf(p, sizeof(p), "%.0f%%", pct);
                make_label(card, &tz_font_9, t.text, p, 270, 16, 36, LV_TEXT_ALIGN_RIGHT);
            } else if (i == 0 && st.installed) {
                make_label(card, &tz_font_9, t.dim, "includes country", 70, 15);
            } else if (i == 1) {
                make_label(card, &tz_font_9, t.dim, "network owner (AS number)", 70, 15);
            }
        }
        std::string foot = std::string("Auto-update monthly: ") + (g.auto_update ? "On" : "Off") + " · " +
                           (dbip ? "Data: CC BY 4.0 db-ip.com" : "Data: MaxMind GeoLite2 EULA");
        if (!js.last_error.empty()) foot = "Last download failed: " + js.last_error;
        make_label(scr, &tz_font_9, js.last_error.empty() ? t.dim : t.threat, foot, 6, kContentY + 115, 308);
        make_label(scr, &tz_font_9, t.dim,
                   g.mode == tz::GeoMode::Online ? "Location mode is Online: these files are not used"
                                                 : "Without databases, locations come from ip-api.com",
                   6, kContentY + 127, 308);
        build_footer(scr, {{"D", "download"}, {"U", "update all"}, {"⌫", "delete"}, {"←→", "source"}, {"Esc", "back"}});
    }

    bool key(const KeyEvent& e) override {
        auto& g = app_.cfg().geo;
        if (e.key != Key::Backspace && e.key != Key::Delete) confirm_delete_ = -1;
        switch (e.key) {
            case Key::Up: if (sel_ > 0) --sel_; return true;
            case Key::Down: if (sel_ < 2) ++sel_; return true;
            case Key::Left:
            case Key::Right:
                g.source = g.source == tz::GeoSource::DbIp ? tz::GeoSource::MaxMind : tz::GeoSource::DbIp;
                app_.config_changed();
                return true;
            case Key::Enter: download(kKinds[sel_]); return true;
            case Key::Backspace:
            case Key::Delete: {
                auto js = app_.geoip_jobs().state();
                if (js.active && js.kind == kKinds[sel_]) {
                    app_.geoip_jobs().cancel();
                    app_.toast("Download cancelled", theme().dim);
                    return true;
                }
                if (confirm_delete_ != sel_) {
                    confirm_delete_ = sel_;
                    return true;
                }
                confirm_delete_ = -1;
                if (!app_.demo() && tz::geoip_delete(app_.cfg().geo_dir(), kKinds[sel_])) {
                    if (app_.geo()) app_.geo()->configure(app_.cfg());
                    app_.toast(std::string(kNames[sel_]) + " database deleted", theme().dim);
                }
                return true;
            }
            case Key::Char:
                if (e.ch == 'd' || e.ch == 'D') {
                    download(kKinds[sel_]);
                    return true;
                }
                if (e.ch == 'u' || e.ch == 'U') {
                    const std::string dir = app_.cfg().geo_dir();
                    bool any = false;
                    for (auto k : kKinds)
                        if (tz::geoip_status(dir, k).installed) {
                            download(k);
                            any = true;
                        }
                    if (!any) {
                        download(GeoKind::City);
                        download(GeoKind::Asn);
                    }
                    return true;
                }
                return false;
            default: return false;
        }
    }

private:
    void download(GeoKind kind) {
        if (app_.demo()) return;
        const auto& c = app_.cfg();
        if (c.net.offline) {
            app_.toast("Offline mode is on (Settings › Network)", theme().susp, 3000);
            return;
        }
        if (c.geo.source == tz::GeoSource::MaxMind && (c.geo.maxmind_account.empty() || c.geo.maxmind_key.empty())) {
            app_.toast("Add your MaxMind account ID and licence key in Settings › GeoIP data", theme().susp, 3500);
            return;
        }
        tz::GeoUpdateOptions o;
        o.kind = kind;
        o.source = c.geo.source;
        o.dir = c.geo_dir();
        o.maxmind_account = c.geo.maxmind_account;
        o.maxmind_key = c.geo.maxmind_key;
        o.proxy = c.net.proxy;
        app_.geoip_jobs().enqueue(o);
    }

    int sel_ = 0;
    int confirm_delete_ = -1;
};

}  // namespace

std::unique_ptr<Screen> make_geoip_screen(App& app) { return std::make_unique<GeoIpScreen>(app); }

}  // namespace tzapp
