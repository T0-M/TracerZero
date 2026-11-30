// 03: everything known about one hop.
#include <cstdio>

#include "app.hpp"
#include "net/ipclass.hpp"

namespace tzapp {
namespace {

double st_min(const tz::HopView& h) { return h.hop.stats.min(); }

class DetailScreen : public Screen {
public:
    using Screen::Screen;

    void build(lv_obj_t* scr) override {
        const Theme& t = theme();
        const Snapshot& s = app_.snap();
        HeaderInfo hd;
        hd.tab = app_.last_view() == ScreenId::Map ? 0 : 1;
        hd.crumb = s.target;
        hd.right = app_.header_status();
        hd.right_alert = app_.header_alert();
        build_header(scr, hd);
        build_footer(scr, {{"V", "re-check"}, {"↑↓", "hop"}, {"Esc", "back"}});

        int sel = app_.selected();
        if (sel < 0 || sel >= int(s.hops.size())) return;
        const auto& h = s.hops[size_t(sel)];

        lv_color_t edge = h.flagged() ? t.threat : h.suspicious() ? t.susp : t.panel2;
        lv_obj_t* box = make_box(scr, 3, kContentY + 3, 314, kContentH - 6, t.panel, 4);
        set_border(box, edge, 1);

        int x0 = 8;
        if (h.flagged() || h.suspicious()) {
            make_ring(box, 14, 10, 10, edge, 2);
            x0 = 24;
        }
        std::string title = "Hop " + std::to_string(h.hop.ttl);
        if (!h.addr.valid()) title += " · no reply";
        else if (!h.hostname.empty()) title += " · " + h.hostname;
        else if (h.hop.is_destination) title += " · destination";
        make_label(box, &tz_font_12b, t.text, title, x0, 2, 300 - x0);

        int y = 19;
        auto row = [&](const char* k, const std::string& v, lv_color_t c) {
            make_label(box, &tz_font_10, t.dim, k, 8, y);
            make_label(box, &tz_font_10, c, v, 62, y, 244);
            y += 12;
        };
        if (!h.addr.valid()) {
            row("Probes", std::to_string(h.hop.stats.sent()) + " sent, none answered", t.text);
            row("Why", "the router does not reply to probes, or rate-limits them", t.dim);
            return;
        }
        std::string ip = h.addr.str();
        if (tz::is_local_scope(h.cls)) ip += "  (" + place_line(h) + ")";
        if (h.hop.addrs.size() > 1) ip += "  +" + std::to_string(h.hop.addrs.size() - 1) + " more (ECMP)";
        row("IP", ip, t.text);
        if (h.geo.asn) row("ASN", "AS" + std::to_string(h.geo.asn) + " " + h.geo.as_org, t.text);
        else row("ASN", "—", t.dim);
        std::string loc;
        if (!h.geo.city.empty()) loc = h.geo.city;
        if (!h.geo.region.empty() && h.geo.region != h.geo.city) loc += (loc.empty() ? "" : ", ") + h.geo.region;
        if (!h.geo.country_iso.empty()) loc += (loc.empty() ? "" : ", ") + h.geo.country_iso;
        if (h.geo.has_location) {
            char ll[48];
            std::snprintf(ll, sizeof(ll), "  %.2f, %.2f", h.geo.lat, h.geo.lon);
            loc += ll;
        }
        if (h.geo_suspect) {
            char why[96];
            std::snprintf(why, sizeof(why), "anycast: %.0f ms is too fast for ", st_min(h));
            row("Location", why + (h.geo.city.empty() ? h.geo.country_iso : h.geo.city + ", " + h.geo.country_iso),
                t.susp);
        } else {
            row("Location", loc.empty() ? place_line(h) : loc, loc.empty() ? t.dim : t.text);
        }
        const auto& st = h.hop.stats;
        row("RTT", "min " + fmt_ms(st.min()) + "  avg " + fmt_ms(st.avg()) + "  max " + fmt_ms(st.max()) + "  jit " +
                       fmt_ms(st.jitter()),
            latency_color(app_.cfg(), st.avg()));
        char loss[48];
        std::snprintf(loss, sizeof(loss), "%.0f%% (%u/%u)", st.loss_pct(), st.sent() - st.received(), st.sent());
        row("Loss", loss + (h.hop.flag.empty() ? std::string() : "  " + h.hop.flag), t.text);

        y += 2;
        make_box(box, 8, y, 298, 1, t.panel2);
        y += 4;
        const auto& v = (h.vt_ip && (h.vt_ip->flagged() || !h.vt_domain)) ? h.vt_ip : h.vt_domain;
        make_label(box, &tz_font_11, h.flagged() ? t.threat : h.suspicious() ? t.susp : t.dim, "VirusTotal", 8, y);
        std::string line1, line2;
        lv_color_t c1 = t.text;
        const auto& cfg = app_.cfg();
        if (!cfg.intel.enabled) {
            line1 = "off";
            line2 = "turn it on in Settings › Threat intel";
            c1 = t.dim;
        } else if (cfg.intel.skip_private && tz::is_local_scope(h.cls)) {
            line1 = "not checked";
            line2 = "private address";
            c1 = t.dim;
        } else if (!v) {
            line1 = "waiting";
            line2 = "queued (free tier allows 4 lookups a minute)";
            c1 = t.dim;
        } else if (v->status == tz::VtVerdict::Error) {
            line1 = "error";
            line2 = v->error;
            c1 = t.threat;
        } else if (v->status == tz::VtVerdict::NotFound) {
            line1 = "not in VirusTotal";
            c1 = t.dim;
        } else {
            line1 = std::to_string(v->malicious) + " malicious · " + std::to_string(v->suspicious) + " suspicious · " +
                    std::to_string(v->harmless + v->undetected) + " clean";
            c1 = h.flagged() ? t.threat : h.suspicious() ? t.susp : t.good;
        }
        if (v && line2.empty()) {
            line2 = std::string(v->kind == tz::IntelKind::Ip ? "IP" : "domain") +
                    (h.flagged() ? " flagged" : h.suspicious() ? " suspicious" : " checked");
            std::string when = ago(v->fetched_at, app_.now_s());
            if (!when.empty()) line2 += " · " + when;
            line2 += " · cached " + std::to_string(cfg.intel.cache_ttl_h) + "h";
        }
        make_label(box, &tz_font_11, c1, line1, 72, y, 236);
        make_label(box, &tz_font_9, t.dim, line2, 72, y + 13, 236);
    }

    bool key(const KeyEvent& e) override {
        const auto& hops = app_.snap().hops;
        int sel = app_.selected();
        switch (e.key) {
            case Key::Up: if (sel > 0) app_.select(sel - 1); return true;
            case Key::Down: if (sel + 1 < int(hops.size())) app_.select(sel + 1); return true;
            case Key::Enter: app_.back(); return true;
            case Key::Char:
                if (e.ch == 'v' || e.ch == 'V') {
                    app_.recheck_selected();
                    return true;
                }
                return false;
            default: return false;
        }
    }
};

}  // namespace

std::unique_ptr<Screen> make_detail_screen(App& app) { return std::make_unique<DetailScreen>(app); }

}  // namespace tzapp
