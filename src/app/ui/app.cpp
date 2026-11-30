#include <algorithm>
#include <cctype>
#include "app.hpp"

#include <sys/stat.h>

#include <chrono>
#include <cstdio>
#include <ctime>

#include "display.hpp"
#include "input.hpp"
#include "net/ipclass.hpp"
#include "store/export.hpp"
#include "store/fsutil.hpp"

namespace tzapp {

using namespace tz;

namespace {
constexpr uint32_t kHoldExitMs = 700;
constexpr uint32_t kHoldHintMs = 200;

bool repeatable(const KeyEvent& e) {
    switch (e.key) {
        case Key::Up: case Key::Down: case Key::Left: case Key::Right:
        case Key::PageUp: case Key::PageDown: case Key::Backspace: case Key::Delete:
            return true;
        case Key::Char: return e.ch == '+' || e.ch == '-' || e.ch == '=';
        default: return false;
    }
}
}  // namespace

// ---------------------------------------------------------------- shared helpers

lv_color_t latency_color(const Config& cfg, double ms) {
    if (!(ms >= 0)) return theme().dim;
    return rgb(bucket_rgb(bucket_for(ms, cfg.map.thresholds), cfg.map.palette));
}

std::string place_line(const HopView& h) {
    if (is_local_scope(h.cls)) {
        switch (h.cls) {
            case IpClass::Cgnat: return "CGNAT (carrier NAT)";
            case IpClass::LinkLocal: return "link-local";
            case IpClass::Loopback: return "loopback";
            default: return "private network";
        }
    }
    if (h.geo_suspect) return "anycast / CDN (near you)";
    std::string s;
    if (!h.geo.city.empty()) s = h.geo.city;
    if (!h.geo.country_iso.empty()) s += (s.empty() ? "" : ", ") + h.geo.country_iso;
    else if (!h.geo.country.empty()) s += (s.empty() ? "" : ", ") + h.geo.country;
    return s.empty() ? "location unknown" : s;
}

std::string vt_short(const HopView& h) {
    const auto& v = h.vt_ip ? h.vt_ip : h.vt_domain;
    if (h.flagged()) {
        int m = std::max(h.vt_ip ? h.vt_ip->malicious : 0, h.vt_domain ? h.vt_domain->malicious : 0);
        return std::to_string(m);
    }
    if (h.suspicious()) {
        int s = std::max(h.vt_ip ? h.vt_ip->suspicious : 0, h.vt_domain ? h.vt_domain->suspicious : 0);
        return std::to_string(s);
    }
    if (!v) return "—";
    switch (v->status) {
        case VtVerdict::Clean: return "ok";
        case VtVerdict::NotFound: return "new";
        case VtVerdict::Error: return "err";
        default: return "—";
    }
}

// ---------------------------------------------------------------- GeoIP jobs

GeoIpJobs::~GeoIpJobs() {
    cancel_ = true;
    {
        std::lock_guard<std::mutex> lk(mu_);
        queue_.clear();
    }
    if (th_.joinable()) th_.join();
}

void GeoIpJobs::enqueue(const GeoUpdateOptions& o) {
    std::lock_guard<std::mutex> lk(mu_);
    if (st_.active && st_.kind == o.kind) return;
    for (const auto& q : queue_)
        if (q.kind == o.kind) return;
    queue_.push_back(o);
    if (!st_.active) {
        if (th_.joinable()) th_.join();
        st_.active = true;
        st_.last_error.clear();
        cancel_ = false;
        th_ = std::thread([this] { run(); });
    }
}

void GeoIpJobs::cancel() {
    std::lock_guard<std::mutex> lk(mu_);
    queue_.clear();
    cancel_ = true;
}

bool GeoIpJobs::busy() const {
    std::lock_guard<std::mutex> lk(mu_);
    return st_.active;
}

GeoIpJobs::State GeoIpJobs::state() const {
    std::lock_guard<std::mutex> lk(mu_);
    State s = st_;
    s.queued.clear();
    for (const auto& q : queue_) s.queued.push_back(q.kind);
    return s;
}

void GeoIpJobs::run() {
    for (;;) {
        GeoUpdateOptions o;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (queue_.empty() || cancel_) {
                queue_.clear();
                st_.active = false;
                ++st_.generation;
                return;
            }
            o = queue_.front();
            queue_.pop_front();
            st_.kind = o.kind;
            st_.done = st_.total = 0;
        }
        std::string err;
        bool ok = update_geoip(
            app_.http(), o,
            [this](uint64_t done, uint64_t total) {
                std::lock_guard<std::mutex> lk(mu_);
                st_.done = done;
                st_.total = total;
            },
            &cancel_, &err);
        std::lock_guard<std::mutex> lk(mu_);
        if (ok) st_.last_done = to_string(o.kind);
        else st_.last_error = cancel_ ? "cancelled" : err;
        ++st_.generation;
    }
}

// ---------------------------------------------------------------- App

App::App(AppOptions opts) : opts_(std::move(opts)) {
    cfg_path_ = opts_.config_path.empty() ? Config::default_path() : opts_.config_path;
    if (opts_.demo) {
        cfg_.trace.interface = "wlan0";
        cfg_.intel.enabled = true;
        cfg_.intel.api_key = "0000000000000000000000000000000000000000000000000000000000c0ffee";
    } else {
        std::string err;
        cfg_ = Config::load(cfg_path_, &err);
        if (!err.empty()) std::fprintf(stderr, "tracerzero: config: %s (using defaults)\n", err.c_str());
    }
    set_theme(cfg_.display.theme);
    open_services();
    geoip_ = std::make_unique<GeoIpJobs>(*this);

    screens_.push_back(make_new_trace_screen(*this));
    screens_.push_back(make_map_screen(*this));
    screens_.push_back(make_list_screen(*this));
    screens_.push_back(make_detail_screen(*this));
    screens_.push_back(make_settings_screen(*this));
    screens_.push_back(make_geoip_screen(*this));

    if (opts_.demo) {
        snap_ = demo_snapshot();
        sel_ = 7;
        sel_auto_ = false;
        draft_ = "example.com";
    }
    screen(cur_)->enter();
}

App::~App() {
    model_.reset();
    geoip_.reset();
    intel_.reset();
    geo_.reset();
}

void App::open_services() {
    http_ = std::make_unique<CurlHttpClient>();
    if (opts_.demo) {
        cache_.open(":memory:");
        demo_recents(cache_, now_s());
        return;  // no network services in the demo
    }
    std::string err;
    make_dirs(data_dir());
    if (!cache_.open(data_dir() + "/tracerzero.db", &err))
        std::fprintf(stderr, "tracerzero: cache: %s\n", err.c_str());
    geo_ = std::make_unique<GeoService>(*http_, cache_.is_open() ? &cache_ : nullptr, cfg_);
    intel_ = std::make_unique<IntelService>(*http_, cache_.is_open() ? &cache_ : nullptr, cfg_);
}

int64_t App::now_s() const {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

Screen* App::screen(ScreenId id) { return screens_[size_t(id)].get(); }

const std::vector<NetInterface>& App::interfaces() {
    if (!ifaces_loaded_) refresh_interfaces();
    return ifaces_;
}

void App::refresh_interfaces() {
    ifaces_.clear();
    if (opts_.demo) {
        NetInterface w;
        w.name = "wlan0";
        w.up = w.running = true;
        w.v4.push_back(*IpAddr::parse("192.168.1.23"));
        ifaces_.push_back(w);
        NetInterface u;
        u.name = "usb0";
        u.up = u.running = true;
        u.v4.push_back(*IpAddr::parse("10.42.0.2"));
        ifaces_.push_back(u);
    } else {
        for (auto& i : list_interfaces())
            if (!i.loopback && i.up) ifaces_.push_back(i);
    }
    ifaces_loaded_ = true;
}

void App::config_changed() {
    set_theme(cfg_.display.theme);
    if (!opts_.demo) {
        std::string err;
        if (!cfg_.save(cfg_path_, &err)) toast("Could not save settings: " + err, theme().threat, 4000);
        if (geo_) geo_->configure(cfg_);
        if (intel_) intel_->configure(cfg_);
    }
    refresh();
}

void App::select(int i) {
    if (snap_.hops.empty()) {
        sel_ = -1;
        return;
    }
    sel_ = std::clamp(i, 0, int(snap_.hops.size()) - 1);
    sel_auto_ = false;
    refresh();
}

void App::start_trace(const std::string& target) {
    if (target.empty()) return;
    draft_ = target;
    sel_ = -1;
    sel_auto_ = true;
    map_auto_fit_ = true;
    if (opts_.demo) {
        snap_ = demo_snapshot();
        go(last_view_);
        return;
    }
    model_.reset();
    snap_ = Snapshot();
    snap_.target = target;
    snap_.started = true;
    snap_.running = true;
    snap_.protocol = to_string(cfg_.trace.proto);
    snap_.interface = cfg_.trace.interface;
    snap_.started_at = now_s();
    model_ = std::make_unique<TraceModel>(cfg_, geo_.get(), cfg_.intel.enabled ? intel_.get() : nullptr);
    model_->start(target);
    seen_rev_ = ~0ULL;
    was_running_ = true;
    go(last_view_);
}

void App::stop_trace() {
    if (model_) model_->stop();
}

void App::retrace() {
    if (!snap_.target.empty()) start_trace(snap_.target);
}

void App::recheck_selected() {
    if (sel_ < 0 || sel_ >= int(snap_.hops.size())) return;
    const auto& h = snap_.hops[size_t(sel_)];
    if (!h.addr.valid()) return;
    if (!cfg_.intel.enabled || cfg_.effective_vt_key().empty()) {
        toast("Turn on VirusTotal and add an API key in Settings", theme().susp, 3500);
        return;
    }
    if (cfg_.intel.skip_private && is_local_scope(h.cls)) {
        toast("Private addresses are not checked", theme().dim);
        return;
    }
    if (model_) model_->recheck(h.addr);
    toast("Checking " + h.addr.str() + " with VirusTotal", theme().accent);
}

void App::export_trace() {
    if (snap_.hops.empty()) return;
    TraceRecord r;
    r.target = snap_.target;
    r.destination = snap_.destination;
    r.protocol = snap_.protocol;
    r.interface = snap_.interface;
    r.started_at = snap_.started_at;
    r.hops = snap_.hops;
    std::string dir = data_dir() + "/exports", err;
    if (opts_.demo) dir = "/tmp";
    make_dirs(dir);
    std::string base = tz::export_trace(r, dir, &err);
    if (base.empty()) toast("Export failed: " + err, theme().threat, 4000);
    else toast("Saved " + base + ".json/.csv", theme().good, 4000);
}

void App::go(ScreenId id) {
    if (id == cur_) {
        refresh();
        return;
    }
    if (id == ScreenId::Map || id == ScreenId::List) {
        last_view_ = id;
        stack_.clear();
    } else if (id != ScreenId::NewTrace) {
        stack_.push_back(cur_);
    } else {
        stack_.clear();
    }
    cur_ = id;
    show_help = false;
    screen(id)->enter();
    refresh();
}

void App::back() {
    if (!stack_.empty()) {
        cur_ = stack_.back();
        stack_.pop_back();
    } else if (cur_ == ScreenId::Map || cur_ == ScreenId::List) {
        cur_ = ScreenId::NewTrace;
    } else if (cur_ == ScreenId::NewTrace && snap_.started) {
        cur_ = last_view_;
    } else {
        return;
    }
    screen(cur_)->enter();
    refresh();
}

void App::toast(const std::string& msg, lv_color_t color, int ms) {
    toast_.text = msg;
    toast_.color = color;
    toast_.until = lv_tick_get() + uint32_t(ms);
    refresh();
}

void App::edit_text(const std::string& title, const std::string& value, bool secret,
                    std::function<void(const std::string&)> done) {
    editor_.active = true;
    editor_.title = title;
    editor_.value = value;
    editor_.cursor = value.size();
    editor_.secret = secret;
    editor_.done = std::move(done);
    refresh();
}

bool App::editor_key(const KeyEvent& e) {
    auto& ed = editor_;
    switch (e.key) {
        case Key::Esc: ed.active = false; break;
        case Key::Enter: {
            ed.active = false;
            auto done = std::move(ed.done);
            if (done) done(ed.value);
            break;
        }
        case Key::Left: if (ed.cursor > 0) --ed.cursor; break;
        case Key::Right: if (ed.cursor < ed.value.size()) ++ed.cursor; break;
        case Key::Home: ed.cursor = 0; break;
        case Key::End: ed.cursor = ed.value.size(); break;
        case Key::Backspace:
            if (ed.cursor > 0) ed.value.erase(--ed.cursor, 1);
            break;
        case Key::Delete:
            if (ed.cursor < ed.value.size()) ed.value.erase(ed.cursor, 1);
            break;
        case Key::Char:
            if (ed.value.size() < 200) ed.value.insert(ed.cursor++, 1, e.ch);
            break;
        default: break;
    }
    refresh();
    return true;
}

bool App::view_key(const KeyEvent& e) {
    if (e.key == Key::Tab) {
        go(cur_ == ScreenId::Map ? ScreenId::List : ScreenId::Map);
        return true;
    }
    if (e.key == Key::Enter) {
        if (sel_ >= 0) go(ScreenId::Detail);
        return true;
    }
    if (e.key == Key::Home) { select(0); return true; }
    if (e.key == Key::End) { select(int(snap_.hops.size()) - 1); return true; }
    if (e.key != Key::Char) return false;
    switch (e.ch) {
        case 'r': case 'R': retrace(); return true;
        case 'e': case 'E': export_trace(); return true;
        case 'v': case 'V': recheck_selected(); return true;
        case ' ':
            if (snap_.running) {
                stop_trace();
                toast("Stopped", theme().dim);
            } else {
                retrace();
            }
            return true;
        default: return false;
    }
}

void App::inject(const KeyEvent& in) {
    // Hold Esc to exit; a short press is "back".
    if (in.key == Key::Esc) {
        if (in.pressed && !in.repeat) {
            esc_down_ = true;
            esc_down_at_ = lv_tick_get();
        } else if (!in.pressed && esc_down_) {
            esc_down_ = false;
            if (exit_hint_) {
                exit_hint_ = false;
                toast_.until = 0;
            }
            if (lv_tick_get() - esc_down_at_ < kHoldExitMs) {
                KeyEvent e = KeyEvent::of(Key::Esc);
                handle_key(e);
            }
            refresh();
        }
        return;
    }
    if (!in.pressed) return;
    if (in.repeat && !repeatable(in)) return;
    handle_key(in);
}

void App::handle_key(const KeyEvent& in) {
    if (in.key == Key::Screenshot) {
        save_screenshot();
        return;
    }
    if (in.key == Key::Help) {
        show_help = !show_help;
        refresh();
        return;
    }
    if (show_help) {
        if (in.key == Key::Esc || in.key == Key::Enter) show_help = false;
        refresh();
        return;
    }
    if (editor_.active) {
        editor_key(in);
        return;
    }
    Screen* s = screen(cur_);
    KeyEvent e = apply_dpad(in, s->text_entry());
    if (s->key(e)) {
        refresh();
        return;
    }
    if (e.key == Key::Esc) {
        back();
        return;
    }
    if (e.key == Key::Char && !s->text_entry()) {
        switch (e.ch) {
            case 's': case 'S':
                if (cur_ != ScreenId::Settings) go(ScreenId::Settings);
                return;
            case 't': case 'T':
                go(ScreenId::NewTrace);
                return;
            default: break;
        }
    }
}

void App::poll_model() {
    if (!model_) return;
    uint64_t rev = model_->revision();
    bool running = model_->running();
    if (rev == seen_rev_ && running == was_running_) return;
    seen_rev_ = rev;
    snap_.hops = model_->hops();
    snap_.target = model_->target();
    snap_.destination = model_->destination();
    snap_.target_vt = model_->target_verdict();
    snap_.error = model_->error();
    snap_.cycles = model_->cycles();
    snap_.running = running;
    if (sel_auto_) {
        sel_ = -1;
        for (int i = int(snap_.hops.size()) - 1; i >= 0; --i)
            if (snap_.hops[size_t(i)].addr.valid()) {
                sel_ = i;
                break;
            }
    }
    if (sel_ >= int(snap_.hops.size())) sel_ = int(snap_.hops.size()) - 1;
    if (was_running_ && !running && snap_.error.empty()) {
        RecentTarget r;
        r.target = snap_.target;
        r.hops = int(snap_.hops.size());
        for (const auto& h : snap_.hops)
            if (h.hop.is_destination) r.last_ms = h.hop.stats.avg();
        r.at = now_s();
        cache_.add_recent(r);
    }
    was_running_ = running;
    refresh();
}

std::string App::vt_status() const {
    if (!cfg_.intel.enabled) return "VT off";
    if (cfg_.effective_vt_key().empty()) return "VT no key";
    if (intel_) {
        auto st = intel_->status();
        if (st.quota_exhausted) return "VT quota used";
        if (!st.last_error.empty()) return "VT error";
    }
    return "VT on";
}

std::string App::geo_status() const {
    if (cfg_.net.offline || cfg_.geo.mode == GeoMode::Offline) {
        if (geo_ && geo_->status().offline_db) return "GeoIP offline";
        return opts_.demo ? "GeoIP ok" : "GeoIP none";
    }
    if (geo_ && geo_->status().offline_db) return "GeoIP DB";
    return "GeoIP online";
}

std::string App::header_status() const {
    if (!snap_.error.empty()) return snap_.error;
    std::string s = to_string(cfg_.trace.proto);
    for (auto& c : s) c = char(std::toupper(static_cast<unsigned char>(c)));
    if (!snap_.interface.empty()) s += " · " + snap_.interface;
    else if (!cfg_.trace.interface.empty()) s += " · " + cfg_.trace.interface;
    else s += " · auto";
    int responded = 0;
    for (const auto& h : snap_.hops)
        if (h.hop.responded()) ++responded;
    if (snap_.running) {
        s += " · tracing " + std::to_string(snap_.hops.size());
        if (snap_.cycles > 0) s += " · cycle " + std::to_string(snap_.cycles + 1);
    } else if (!snap_.hops.empty()) {
        s += " · " + std::to_string(responded) + "/" + std::to_string(snap_.hops.size()) + " hops";
    }
    if (intel_) {
        auto st = intel_->status();
        if (!st.last_error.empty()) s = "VT: " + st.last_error;
    }
    return s;
}

bool App::header_alert() const {
    if (!snap_.error.empty()) return true;
    return intel_ && !intel_->status().last_error.empty();
}

void App::tick() {
    uint32_t now = lv_tick_get();
    if (esc_down_) {
        uint32_t held = now - esc_down_at_;
        if (held >= kHoldExitMs) {
            quit_ = true;
            return;
        }
        if (held >= kHoldHintMs && !exit_hint_) {
            exit_hint_ = true;
            toast("Hold Esc to exit", theme().susp, 5000);
        }
    }
    if (now - last_poll_ >= 100) {
        last_poll_ = now;
        poll_model();
        auto gs = geoip_->state();
        if (gs.generation != geoip_gen_) {
            geoip_gen_ = gs.generation;
            if (geo_) geo_->configure(cfg_);  // reopen the databases
            refresh();
        }
        if (screen(cur_)->animating()) refresh();
    }
    if (toast_.until && int32_t(now - toast_.until) >= 0) {
        toast_.until = 0;
        exit_hint_ = false;
        refresh();
    }
    if (dirty_) render();
}

void App::render() {
    dirty_ = false;
    lv_obj_t* scr = lv_screen_active();
    lv_obj_clean(scr);
    lv_obj_set_style_bg_color(scr, theme().bg, 0);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, 0);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    screen(cur_)->build(scr);

    if (toast_.until) {
        const lv_font_t* f = &tz_font_10;
        lv_point_t sz;
        lv_text_get_size(&sz, toast_.text.c_str(), f, 0, 0, 300, LV_TEXT_FLAG_NONE);
        int w = std::min<int>(sz.x + 14, 310), h = sz.y + 6;
        lv_obj_t* box = make_box(scr, (320 - w) / 2, 170 - kFooterH - h - 4, w, h, theme().panel2, 4);
        set_border(box, toast_.color, 1);
        lv_obj_t* l = make_label(box, f, theme().text, "", 7, 3);
        lv_obj_set_width(l, w - 14);
        lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_WRAP);
        lv_label_set_text(l, toast_.text.c_str());
    }
    if (editor_.active) render_editor(scr);
    if (show_help) render_help(scr);
}

void App::render_editor(lv_obj_t* scr) {
    const Theme& t = theme();
    make_box(scr, 0, 0, 320, 170, t.bg, 0, LV_OPA_70);
    lv_obj_t* box = make_box(scr, 10, 42, 300, 74, t.panel, 6);
    set_border(box, t.accent, 1);
    make_label(box, &tz_font_10, t.dim, editor_.title, 10, 6, 280);
    lv_obj_t* field = make_box(box, 8, 22, 284, 22, t.bg, 4);
    set_border(field, t.accent, 1);
    // Show the part of the text around the cursor.
    std::string v = editor_.value;
    size_t cur = editor_.cursor;
    const size_t max = 36;
    size_t start = cur > max ? cur - max : 0;
    std::string shown = v.substr(start, max + 4);
    size_t c = cur - start;
    shown.insert(std::min(c, shown.size()), "|");
    make_label(field, &tz_font_12b, t.text, shown, 6, 3, 272);
    make_label(box, &tz_font_9, t.dim, "↵ save · Esc cancel · Fn+Z / Fn+C move the cursor", 10, 52, 280);
}

void App::render_help(lv_obj_t* scr) {
    const Theme& t = theme();
    lv_obj_t* box = make_box(scr, 8, 20, 304, 134, t.panel, 6);
    set_border(box, t.accent, 1);
    make_label(box, &tz_font_12b, t.accent, "TracerZero keys", 10, 5);
    static const char* rows[][2] = {
        {"↑ ↓  (F / X)", "select hop or item"},
        {"← →  (Z / C)", "pan map · change setting"},
        {"Tab", "switch map / list"},
        {"↵", "hop details · start trace"},
        {"+  -  G", "zoom in, out, fit route"},
        {"R  Space", "re-trace · stop"},
        {"V  E", "VirusTotal re-check · export"},
        {"T  S", "new trace · settings"},
        {"Esc / hold Esc", "back / exit"},
    };
    int y = 22;
    for (auto& r : rows) {
        make_label(box, &tz_font_10, t.text, r[0], 10, y);
        make_label(box, &tz_font_10, t.dim, r[1], 120, y);
        y += 12;
    }
}

void App::save_screenshot() {
    std::string dir = data_dir() + "/screenshots";
    make_dirs(dir);
    char name[64];
    std::time_t tt = std::time(nullptr);
    std::strftime(name, sizeof(name), "/tracerzero-%Y%m%d-%H%M%S.png", std::localtime(&tt));
    std::string path = dir + name;
    lv_draw_buf_t* snap = lv_snapshot_take(lv_screen_active(), LV_COLOR_FORMAT_RGB888);
    if (!snap) {
        toast("Screenshot failed", theme().threat);
        return;
    }
    std::vector<uint8_t> rgb(size_t(snap->header.w) * snap->header.h * 3);
    for (uint32_t y = 0; y < snap->header.h; ++y) {
        const uint8_t* row = snap->data + size_t(y) * snap->header.stride;
        for (uint32_t x = 0; x < snap->header.w; ++x) {
            uint8_t* d = &rgb[(size_t(y) * snap->header.w + x) * 3];
            d[0] = row[x * 3 + 2];
            d[1] = row[x * 3 + 1];
            d[2] = row[x * 3 + 0];
        }
    }
    int w = int(snap->header.w), h = int(snap->header.h);
    lv_draw_buf_destroy(snap);
    std::string err;
    if (write_png_rgb(path, w, h, rgb, &err)) toast("Saved " + path, theme().good, 3500);
    else toast("Screenshot failed: " + err, theme().threat);
}

int App::run() {
    KeyboardInput kb;
    int n = kb.open(opts_.input);
    if (n == 0) std::fprintf(stderr, "tracerzero: no keyboard found under /dev/input\n");
    if (!opts_.trace.empty()) start_trace(opts_.trace);
    std::deque<KeyEvent> keys;
    while (!quit_) {
        kb.poll(keys);
        while (!keys.empty()) {
            inject(keys.front());
            keys.pop_front();
        }
        tick();
        uint32_t idle = lv_timer_handler();
        lv_delay_ms(std::min<uint32_t>(idle, 10));
    }
    stop_trace();
    return 0;
}

int App::screenshots(const std::string& dir) {
    make_dirs(dir);
    lv_display_t* disp = lv_display_get_default();
    auto shot = [&](const char* name) {
        tick();
        render();
        std::string err;
        if (!save_headless_png(disp, dir + "/" + name + ".png", &err)) {
            std::fprintf(stderr, "tracerzero: %s\n", err.c_str());
            return false;
        }
        std::printf("%s/%s.png\n", dir.c_str(), name);
        return true;
    };
    if (!opts_.trace.empty()) {
        start_trace(opts_.trace);
        auto t0 = std::chrono::steady_clock::now();
        while (std::chrono::steady_clock::now() - t0 < std::chrono::seconds(60)) {
            tick();
            if (model_ && !model_->running()) {
                if (geo_) geo_->wait_idle(5000);
                tick();
                break;
            }
            lv_delay_ms(20);
        }
        poll_model();
    }
    auto press = [&](KeyEvent e) {
        inject(e);
        e.pressed = false;
        inject(e);
    };
    bool ok = true;
    go(ScreenId::NewTrace);
    ok &= shot("00-new-trace");
    go(ScreenId::Map);
    ok &= shot("01-map");
    go(ScreenId::List);
    ok &= shot("02-list");
    go(ScreenId::Detail);
    ok &= shot("03-detail");
    go(ScreenId::Settings);
    press(KeyEvent::of(Key::Right));  // into the Trace items
    press(KeyEvent::of(Key::Down));   // Protocol
    ok &= shot("04-settings");
    stack_.clear();
    go(ScreenId::GeoIp);
    ok &= shot("05-geoip");
    go(ScreenId::Map);
    show_help = true;
    ok &= shot("06-help");
    show_help = false;
    if (opts_.demo) select(7);
    for (int i = 0; i < 3; ++i) press(KeyEvent::chr('+'));
    ok &= shot("07-map-zoomed");
    return ok ? 0 : 1;
}

}  // namespace tzapp
