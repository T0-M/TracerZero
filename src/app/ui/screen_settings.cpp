// 04: settings. Categories on the left, items on the right. Every change is
// saved straight away (config.json, mode 0600).
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <functional>

#include "app.hpp"
#include "store/fsutil.hpp"

namespace tzapp {
namespace {

struct Item {
    std::string label;
    std::function<std::string()> value;
    std::function<void(int)> change;   // ← → (nullptr: read-only)
    std::function<void()> activate;    // ↵ (nullptr: same as →)
    bool dim = false;
};

const char* kCategories[] = {"Trace", "Network", "Threat intel", "GeoIP data", "Map & colours", "Display", "About"};
constexpr int kCatCount = 7;
constexpr int kItemH = 13;
constexpr int kVisible = (kContentH - 4) / kItemH;

std::string on_off(bool b) { return b ? "On" : "Off"; }

void step_int(int& v, int dir, int step, int lo, int hi) { v = std::clamp(v + dir * step, lo, hi); }

template <typename T>
void cycle(T& v, const std::vector<T>& opts, int dir) {
    size_t i = 0;
    for (size_t k = 0; k < opts.size(); ++k)
        if (opts[k] == v) i = k;
    i = (i + opts.size() + size_t(dir > 0 ? 1 : opts.size() - 1)) % opts.size();
    v = opts[i];
}

class SettingsScreen : public Screen {
public:
    using Screen::Screen;

    void enter() override {
        col_ = 0;
        item_ = 0;
        top_ = 0;
    }

    void build(lv_obj_t* scr) override {
        const Theme& t = theme();
        HeaderInfo h;
        h.title = "SETTINGS";
        h.crumb = kCategories[cat_];
        build_header(scr, h);

        for (int i = 0; i < kCatCount; ++i) {
            int y = kContentY + 3 + i * 15;
            if (i == cat_) make_box(scr, 3, y - 1, 88, 14, col_ == 0 ? t.sel : t.panel2, 3);
            make_label(scr, &tz_font_11, i == cat_ ? t.text : t.dim, kCategories[i], 8, y);
        }
        make_box(scr, 94, kContentY, 1, kContentH, t.panel2);

        auto items = make_items();
        if (item_ >= int(items.size())) item_ = int(items.size()) - 1;
        if (item_ < top_) top_ = item_;
        if (item_ >= top_ + kVisible) top_ = item_ - kVisible + 1;
        for (int i = top_; i < int(items.size()) && i < top_ + kVisible; ++i) {
            const auto& it = items[size_t(i)];
            int y = kContentY + 3 + (i - top_) * kItemH;
            bool sel = col_ == 1 && i == item_;
            if (sel) make_box(scr, 96, y - 1, 224, kItemH, t.sel);
            make_label(scr, &tz_font_10, sel ? t.text : t.dim, it.label, 100, y, 80);
            std::string v = it.value ? it.value() : "";
            bool editable = it.change || it.activate;
            if (sel && it.change) v = "‹ " + v + " ›";
            lv_color_t vc = it.dim ? t.dim : sel && editable ? t.accent : t.text;
            make_label(scr, &tz_font_10, vc, v, 182, y, 136);
        }
        if (int(items.size()) > kVisible) {
            int track = kContentH - 6;
            int bar = std::max(8, track * kVisible / int(items.size()));
            int pos = (track - bar) * top_ / std::max(1, int(items.size()) - kVisible);
            make_box(scr, 317, kContentY + 3 + pos, 2, bar, t.panel2, 1);
        }
        if (col_ == 0)
            build_footer(scr, {{"↑↓", "category"}, {"→", "items"}, {"Esc", "back"}});
        else
            build_footer(scr, {{"↑↓", "item"}, {"←→", "change"}, {"↵", "edit"}, {"Esc", "categories"}});
    }

    bool key(const KeyEvent& e) override {
        if (e.key == Key::Tab) {
            cat_ = (cat_ + 1) % kCatCount;
            item_ = top_ = 0;
            return true;
        }
        if (col_ == 0) {
            switch (e.key) {
                case Key::Up: cat_ = (cat_ + kCatCount - 1) % kCatCount; return true;
                case Key::Down: cat_ = (cat_ + 1) % kCatCount; return true;
                case Key::Right:
                case Key::Enter:
                    col_ = 1;
                    item_ = top_ = 0;
                    return true;
                default: return false;  // Esc: back
            }
        }
        auto items = make_items();
        switch (e.key) {
            case Key::Esc: col_ = 0; return true;
            case Key::Up: if (item_ > 0) --item_; return true;
            case Key::Down: if (item_ + 1 < int(items.size())) ++item_; return true;
            case Key::Left:
            case Key::Right: {
                auto& it = items[size_t(item_)];
                if (it.change) {
                    it.change(e.key == Key::Right ? 1 : -1);
                    app_.config_changed();
                }
                return true;
            }
            case Key::Enter: {
                auto& it = items[size_t(item_)];
                if (it.activate) it.activate();
                else if (it.change) {
                    it.change(1);
                    app_.config_changed();
                }
                return true;
            }
            default: return false;
        }
    }

private:
    // A text item edited in the popup editor.
    Item text_item(const std::string& label, std::string* field, bool secret, const std::string& empty_text) {
        Item it;
        it.label = label;
        it.value = [field, secret, empty_text] {
            if (field->empty()) return empty_text;
            return secret ? mask_secret(*field) : *field;
        };
        it.activate = [this, label, field] {
            app_.edit_text(label, *field, false, [this, field](const std::string& v) {
                *field = v;
                app_.config_changed();
            });
        };
        return it;
    }

    Item number_text_item(const std::string& label, double* field, double lo, double hi, bool dim) {
        Item it;
        it.label = label;
        it.dim = dim;
        it.value = [field] {
            char b[32];
            std::snprintf(b, sizeof(b), "%.4f", *field);
            return std::string(b);
        };
        it.activate = [this, label, field, lo, hi] {
            char b[32];
            std::snprintf(b, sizeof(b), "%.4f", *field);
            app_.edit_text(label, b, false, [this, field, lo, hi](const std::string& v) {
                char* end = nullptr;
                double d = std::strtod(v.c_str(), &end);
                if (end == v.c_str() || !std::isfinite(d)) {
                    app_.toast("Not a number", theme().threat);
                    return;
                }
                *field = std::clamp(d, lo, hi);
                app_.config_changed();
            });
        };
        return it;
    }

    std::vector<Item> make_items() {
        tz::Config& c = app_.cfg();
        std::vector<Item> v;
        switch (cat_) {
            case 0: {  // Trace
                auto& tr = c.trace;
                v.push_back({"Interface",
                             [this, &tr] {
                                 if (tr.interface.empty()) return std::string("Automatic");
                                 for (const auto& i : app_.interfaces())
                                     if (i.name == tr.interface) return i.label();
                                 return tr.interface + " (down)";
                             },
                             [this, &tr](int d) {
                                 app_.refresh_interfaces();
                                 std::vector<std::string> names = {""};
                                 for (const auto& i : app_.interfaces()) names.push_back(i.name);
                                 cycle(tr.interface, names, d);
                             },
                             nullptr});
                v.push_back({"Protocol",
                             [&tr] {
                                 std::string s = tz::to_string(tr.proto);
                                 for (auto& ch : s) ch = char(std::toupper(static_cast<unsigned char>(ch)));
                                 return s;
                             },
                             [&tr](int d) {
                                 cycle(tr.proto, {tz::Protocol::Icmp, tz::Protocol::Udp, tz::Protocol::Tcp}, d);
                             },
                             nullptr});
                if (tr.proto == tz::Protocol::Icmp) {
                    v.push_back({"Dest. port", [] { return std::string("not used by ICMP"); }, nullptr, nullptr, true});
                } else {
                    uint16_t* port = tr.proto == tz::Protocol::Udp ? &tr.udp_port : &tr.tcp_port;
                    v.push_back({"Dest. port",
                                 [port, &tr] {
                                     return std::to_string(*port) +
                                            (tr.proto == tz::Protocol::Udp ? " (rises per probe)" : "");
                                 },
                                 [port](int d) { *port = uint16_t(std::clamp(int(*port) + d, 1, 65535)); },
                                 [this, port] {
                                     app_.edit_text("Destination port", std::to_string(*port), false,
                                                    [this, port](const std::string& s) {
                                                        int p = std::atoi(s.c_str());
                                                        if (p >= 1 && p <= 65535) *port = uint16_t(p);
                                                        app_.config_changed();
                                                    });
                                 }});
                }
                v.push_back({"Max hops", [&tr] { return std::to_string(tr.max_hops); },
                             [&tr](int d) { step_int(tr.max_hops, d, 1, std::max(1, tr.first_ttl), 64); }, nullptr});
                v.push_back({"Probes / hop", [&tr] { return std::to_string(tr.probes); },
                             [&tr](int d) { step_int(tr.probes, d, 1, 1, 10); }, nullptr});
                v.push_back({"Timeout", [&tr] { return std::to_string(tr.timeout_ms) + " ms"; },
                             [&tr](int d) { step_int(tr.timeout_ms, d, tr.timeout_ms + d * 250 < 500 ? 100 : 250, 100, 10000); },
                             nullptr});
                v.push_back({"Probe interval", [&tr] { return std::to_string(tr.interval_ms) + " ms"; },
                             [&tr](int d) { step_int(tr.interval_ms, d, 10, 0, 2000); }, nullptr});
                v.push_back({"First TTL", [&tr] { return std::to_string(tr.first_ttl); },
                             [&tr](int d) { step_int(tr.first_ttl, d, 1, 1, tr.max_hops); }, nullptr});
                v.push_back({"Packet size", [&tr] { return std::to_string(tr.payload) + " bytes"; },
                             [&tr](int d) { step_int(tr.payload, d, 8, 0, 1400); }, nullptr});
                v.push_back({"IP version",
                             [&tr] {
                                 return std::string(tr.ip_version == 4   ? "IPv4 only"
                                                    : tr.ip_version == 6 ? "IPv6 only"
                                                                         : "Auto (prefer IPv4)");
                             },
                             [&tr](int d) { cycle(tr.ip_version, {0, 4, 6}, d); }, nullptr});
                v.push_back({"Reverse DNS", [&tr] { return on_off(tr.reverse_dns); },
                             [&tr](int) { tr.reverse_dns = !tr.reverse_dns; }, nullptr});
                v.push_back({"Continuous", [&tr] { return tr.continuous ? std::string("On (mtr-style)") : "Off"; },
                             [&tr](int) { tr.continuous = !tr.continuous; }, nullptr});
                v.push_back({"Refresh every", [&tr] { return std::to_string(tr.cycle_interval_ms) + " ms"; },
                             [&tr](int d) { step_int(tr.cycle_interval_ms, d, 250, 250, 60000); }, nullptr,
                             !tr.continuous});
                break;
            }
            case 1: {  // Network
                auto& n = c.net;
                v.push_back({"Offline mode",
                             [&n] { return n.offline ? std::string("On (no lookups leave the device)") : "Off"; },
                             [&n](int) { n.offline = !n.offline; }, nullptr});
                v.push_back(text_item("HTTP proxy", &n.proxy, false, "none"));
                break;
            }
            case 2: {  // Threat intel
                auto& in = c.intel;
                v.push_back({"VirusTotal", [&in] { return on_off(in.enabled); },
                             [&in](int) { in.enabled = !in.enabled; }, nullptr});
                Item key = text_item("API key", &in.api_key, true, "not set");
                key.value = [&c, &in] {
                    std::string eff = c.effective_vt_key();
                    if (in.api_key.empty() && !eff.empty()) return mask_secret(eff) + " (file)";
                    return mask_secret(in.api_key);
                };
                v.push_back(key);
                v.push_back({"Check hop IPs", [&in] { return on_off(in.check_ips); },
                             [&in](int) { in.check_ips = !in.check_ips; }, nullptr});
                v.push_back({"Check domain", [&in] { return on_off(in.check_domains); },
                             [&in](int) { in.check_domains = !in.check_domains; }, nullptr});
                v.push_back({"Check hop names", [&in] { return on_off(in.check_hop_hostnames); },
                             [&in](int) { in.check_hop_hostnames = !in.check_hop_hostnames; }, nullptr});
                v.push_back({"Skip private", [&in] { return on_off(in.skip_private); },
                             [&in](int) { in.skip_private = !in.skip_private; }, nullptr});
                v.push_back({"Red ring at",
                             [&in] { return std::to_string(in.threshold) + (in.threshold == 1 ? " engine" : " engines"); },
                             [&in](int d) { step_int(in.threshold, d, 1, 1, 100); }, nullptr});
                v.push_back({"Requests / min", [&in] { return std::to_string(in.per_minute); },
                             [&in](int d) { step_int(in.per_minute, d, 1, 1, 1000); }, nullptr});
                v.push_back({"Requests / day", [&in] { return std::to_string(in.per_day); },
                             [&in](int d) { step_int(in.per_day, d, in.per_day + d * 100 <= 1000 ? 100 : 1000, 100, 1000000); },
                             nullptr});
                v.push_back({"Cache for", [&in] { return std::to_string(in.cache_ttl_h) + " h"; },
                             [&in](int d) { step_int(in.cache_ttl_h, d, 6, 0, 24 * 90); }, nullptr});
                v.push_back({"Destination only", [&in] { return on_off(in.destination_only); },
                             [&in](int) { in.destination_only = !in.destination_only; }, nullptr});
                v.push_back({"Used today",
                             [this, &in] {
                                 int used = app_.intel() ? app_.intel()->status().used_today : 0;
                                 return std::to_string(used) + " of " + std::to_string(in.per_day);
                             },
                             nullptr, nullptr, true});
                break;
            }
            case 3: {  // GeoIP data
                auto& g = c.geo;
                v.push_back({"Location from",
                             [&g] {
                                 switch (g.mode) {
                                     case tz::GeoMode::Online: return std::string("Online (ip-api.com)");
                                     case tz::GeoMode::Offline: return std::string("Offline database only");
                                     default: return std::string("Auto (offline DB, else online)");
                                 }
                             },
                             [&g](int d) { cycle(g.mode, {tz::GeoMode::Auto, tz::GeoMode::Online, tz::GeoMode::Offline}, d); },
                             nullptr});
                v.push_back({"Offline source",
                             [&g] { return std::string(g.source == tz::GeoSource::DbIp ? "DB-IP Lite (free)" : "MaxMind GeoLite2"); },
                             [&g](int d) { cycle(g.source, {tz::GeoSource::DbIp, tz::GeoSource::MaxMind}, d); }, nullptr});
                if (g.source == tz::GeoSource::MaxMind) {
                    v.push_back(text_item("MaxMind account", &g.maxmind_account, false, "not set"));
                    v.push_back(text_item("Licence key", &g.maxmind_key, true, "not set"));
                }
                v.push_back({"Auto-update", [&g] { return g.auto_update ? std::string("Monthly") : "Off"; },
                             [&g](int) { g.auto_update = !g.auto_update; }, nullptr});
                v.push_back({"Databases",
                             [&c] {
                                 std::string dir = c.geo_dir();
                                 std::string s;
                                 for (auto k : {tz::GeoKind::City, tz::GeoKind::Asn, tz::GeoKind::Country}) {
                                     if (tz::geoip_status(dir, k).installed) s += std::string(s.empty() ? "" : ", ") + tz::to_string(k);
                                 }
                                 return (s.empty() ? std::string("none installed") : s) + "  ↵";
                             },
                             nullptr, [this] { app_.go(ScreenId::GeoIp); }});
                break;
            }
            case 4: {  // Map & colours
                auto& m = c.map;
                const char* names[3] = {"Green below", "Yellow below", "Orange below"};
                for (int k = 0; k < 3; ++k) {
                    v.push_back({names[k], [&m, k] { return fmt_ms(m.thresholds.ms[size_t(k)]) + " ms"; },
                                 [&m, k](int d) {
                                     double lo = k > 0 ? m.thresholds.ms[size_t(k - 1)] + 10 : 10;
                                     double hi = k < 2 ? m.thresholds.ms[size_t(k + 1)] - 10 : 2000;
                                     m.thresholds.ms[size_t(k)] = std::clamp(m.thresholds.ms[size_t(k)] + d * 10.0, lo, hi);
                                 },
                                 nullptr});
                }
                v.push_back({"Colour by",
                             [&m] { return std::string(m.delta_mode ? "Increase per hop" : "Round-trip time"); },
                             [&m](int) { m.delta_mode = !m.delta_mode; }, nullptr});
                v.push_back({"Palette",
                             [&m] { return std::string(m.palette ? "Colour-blind safe" : "Default"); },
                             [&m](int) { m.palette = m.palette ? 0 : 1; }, nullptr});
                v.push_back({"Home location",
                             [&m] { return std::string(m.home_auto ? "Auto (first public hop)" : "Manual"); },
                             [&m](int) { m.home_auto = !m.home_auto; }, nullptr});
                v.push_back(number_text_item("Home latitude", &m.home_lat, -90, 90, m.home_auto));
                v.push_back(number_text_item("Home longitude", &m.home_lon, -180, 180, m.home_auto));
                v.push_back({"City labels", [&m] { return on_off(m.labels); }, [&m](int) { m.labels = !m.labels; },
                             nullptr});
                break;
            }
            case 5: {  // Display
                auto& d = c.display;
                v.push_back({"Theme", [&d] { return std::string(d.theme ? "High contrast" : "Dark"); },
                             [&d](int) { d.theme = d.theme ? 0 : 1; }, nullptr});
                v.push_back({"Hop names",
                             [&d] { return std::string(d.show_hostnames ? "Hostnames" : "IP addresses"); },
                             [&d](int) { d.show_hostnames = !d.show_hostnames; }, nullptr});
                break;
            }
            default: {  // About
                auto info = [&v](const char* k, std::string val) {
                    v.push_back({k, [val] { return val; }, nullptr, nullptr});
                };
                info("Version", TZ_VERSION);
                info("Locations", "DB-IP Lite (CC BY 4.0)");
                info("", "ip-api.com (online)");
                info("Threat intel", "VirusTotal (your key)");
                info("Basemap", "Natural Earth (public domain)");
                info("Font", "Inter (SIL OFL 1.1)");
                info("Licence", "MIT");
                info("Source", "github.com/T0-M/TracerZero");
                info("Data folder", tz::data_dir());
                break;
            }
        }
        return v;
    }

    int cat_ = 0, col_ = 0, item_ = 0, top_ = 0;
};

}  // namespace

std::unique_ptr<Screen> make_settings_screen(App& app) { return std::make_unique<SettingsScreen>(app); }

}  // namespace tzapp
