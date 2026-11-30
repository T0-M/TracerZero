// 00: target entry, recent targets and interface choice.
#include <algorithm>
#include <cctype>
#include "app.hpp"

namespace tzapp {
namespace {

class NewTraceScreen : public Screen {
public:
    using Screen::Screen;

    void enter() override {
        recents_ = app_.cache().recents(5);
        cursor_ = app_.draft_target().size();
        focus_ = 0;
    }

    bool text_entry() const override { return focus_ == 0; }

    void build(lv_obj_t* scr) override {
        const Theme& t = theme();
        auto& cfg = app_.cfg();
        HeaderInfo h;
        h.title = "TRACERZERO";
        std::string proto = tz::to_string(cfg.trace.proto);
        for (auto& c : proto) c = char(std::toupper(static_cast<unsigned char>(c)));
        h.right = (cfg.trace.interface.empty() ? std::string("auto") : cfg.trace.interface) + " · " + proto +
                  " · " + app_.vt_status() + " · " + app_.geo_status();
        build_header(scr, h);

        make_label(scr, &tz_font_10, t.dim, "Trace to", 8, 22);
        lv_obj_t* field = make_box(scr, 6, 36, 308, 22, t.panel, 4);
        set_border(field, focus_ == 0 ? t.accent : t.panel2, 1);
        std::string text = app_.draft_target();
        if (focus_ == 0) text.insert(std::min(cursor_, text.size()), "|");
        if (text.empty()) make_label(field, &tz_font_12b, t.dim, "hostname or IP address", 6, 3);
        else make_label(field, &tz_font_14b, t.text, text, 6, 2, 296);

        make_label(scr, &tz_font_10, t.dim, recents_.empty() ? "No recent traces yet" : "Recent", 8, 64);
        int y = 78;
        for (size_t i = 0; i < recents_.size(); ++i) {
            const auto& r = recents_[i];
            bool sel = focus_ == int(i) + 1;
            if (sel) make_box(scr, 4, y - 1, 312, 14, t.sel, 3);
            make_label(scr, &tz_font_11, t.text, r.target, 12, y, 104);
            std::string meta = std::to_string(r.hops) + " hops";
            if (r.last_ms >= 0) meta += " · " + fmt_ms(r.last_ms) + " ms";
            std::string when = ago(r.at, app_.now_s());
            if (!when.empty()) meta += " · " + when;
            make_label(scr, &tz_font_10, t.dim, meta, 120, y + 1, 190);
            y += 14;
        }

        if (focus_ == 0)
            build_footer(scr, {{"↵", "trace"}, {"↓", "recent · menu"}, {"Tab", "interface"}});
        else
            build_footer(scr, {{"↵", "trace"}, {"S", "setup"}, {"Tab", "interface"}, {"↑", "edit"}});
    }

    bool key(const KeyEvent& e) override {
        std::string& d = app_.draft_target();
        if (e.key == Key::Tab) {
            cycle_interface();
            return true;
        }
        if (focus_ == 0) {
            switch (e.key) {
                case Key::Enter: {
                    std::string target = trim(d);
                    if (target.empty()) return true;
                    app_.start_trace(target);
                    return true;
                }
                case Key::Down: focus_ = 1; return true;
                case Key::Left: if (cursor_ > 0) --cursor_; return true;
                case Key::Right: if (cursor_ < d.size()) ++cursor_; return true;
                case Key::Home: cursor_ = 0; return true;
                case Key::End: cursor_ = d.size(); return true;
                case Key::Backspace:
                    if (cursor_ > 0 && cursor_ <= d.size()) d.erase(--cursor_, 1);
                    return true;
                case Key::Delete:
                    if (cursor_ < d.size()) d.erase(cursor_, 1);
                    return true;
                case Key::Char:
                    if (e.ch != ' ' && d.size() < 253) d.insert(cursor_++, 1, e.ch);
                    return true;
                default: return false;
            }
        }
        // Focus is on the recent list (letters are shortcuts here).
        switch (e.key) {
            case Key::Up:
                --focus_;
                if (focus_ == 0) cursor_ = d.size();
                return true;
            case Key::Down:
                if (focus_ < int(recents_.size())) ++focus_;
                return true;
            case Key::Enter:
                if (focus_ - 1 < int(recents_.size())) {
                    d = recents_[size_t(focus_ - 1)].target;
                    app_.start_trace(d);
                }
                return true;
            case Key::Backspace:
                focus_ = 0;
                cursor_ = d.size();
                return true;
            default: return false;
        }
    }

private:
    static std::string trim(const std::string& s) {
        size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t");
        return a == std::string::npos ? "" : s.substr(a, b - a + 1);
    }

    void cycle_interface() {
        app_.refresh_interfaces();
        const auto& all = app_.interfaces();
        auto& cur = app_.cfg().trace.interface;
        // Order: auto, then each interface.
        int idx = -1;
        for (size_t i = 0; i < all.size(); ++i)
            if (all[i].name == cur) idx = int(i);
        idx = (idx + 1 >= int(all.size())) ? -1 : idx + 1;
        cur = idx < 0 ? "" : all[size_t(idx)].name;
        app_.config_changed();
        app_.toast(idx < 0 ? "Interface: automatic" : "Interface: " + all[size_t(idx)].label(), theme().accent,
                   1500);
    }

    std::vector<tz::RecentTarget> recents_;
    size_t cursor_ = 0;
    int focus_ = 0;  // 0 = text field, n = recent n
};

}  // namespace

std::unique_ptr<Screen> make_new_trace_screen(App& app) { return std::make_unique<NewTraceScreen>(app); }

}  // namespace tzapp
