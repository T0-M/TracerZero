#pragma once
#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "enrich/geo_service.hpp"
#include "intel/intel_service.hpp"
#include "lvgl.h"
#include "map_render.hpp"
#include "net/http.hpp"
#include "net/interfaces.hpp"
#include "keys.hpp"
#include "store/cache.hpp"
#include "store/config.hpp"
#include "trace_model.hpp"
#include "widgets.hpp"

namespace tzapp {

class KeyboardInput;

enum class ScreenId { NewTrace, Map, List, Detail, Settings, GeoIp };

// What the screens draw: a copy of the trace taken whenever it changes.
struct Snapshot {
    std::string target;
    tz::IpAddr destination;
    std::vector<tz::HopView> hops;
    std::optional<tz::VtVerdict> target_vt;
    bool running = false;
    bool started = false;
    std::string error;
    int cycles = 0;
    std::string protocol, interface;
    int64_t started_at = 0;
};

class App;

class Screen {
public:
    explicit Screen(App& app) : app_(app) {}
    virtual ~Screen() = default;
    virtual void enter() {}
    virtual void build(lv_obj_t* scr) = 0;   // header, content and footer
    virtual bool key(const KeyEvent& e) = 0;  // true if handled
    virtual bool text_entry() const { return false; }
    virtual bool animating() const { return false; }  // refresh every tick

protected:
    App& app_;
};

// Background GeoIP database downloads (they keep going when you leave the
// GeoIP screen).
class GeoIpJobs {
public:
    explicit GeoIpJobs(App& app) : app_(app) {}
    ~GeoIpJobs();
    void enqueue(const tz::GeoUpdateOptions& opts);
    void cancel();
    bool busy() const;
    struct State {
        bool active = false;
        tz::GeoKind kind = tz::GeoKind::City;
        uint64_t done = 0, total = 0;
        std::vector<tz::GeoKind> queued;
        std::string last_error;
        std::string last_done;  // "city" after a successful install
        uint64_t generation = 0;  // bumps whenever something finishes
    };
    State state() const;

private:
    void run();
    App& app_;
    mutable std::mutex mu_;
    std::deque<tz::GeoUpdateOptions> queue_;
    State st_;
    std::atomic<bool> cancel_{false};
    std::thread th_;
};

struct AppOptions {
    std::string config_path;      // empty = ~/.config/tracerzero/config.json
    std::string fb = "/dev/fb0";
    std::string input;            // empty = scan /dev/input
    bool demo = false;            // sample data, nothing touches the network
    std::string screenshot_dir;   // render each screen to PNG and exit
    std::string trace;            // start tracing this target right away
};

class App {
public:
    explicit App(AppOptions opts);
    ~App();

    int run();                      // the device main loop
    int screenshots(const std::string& dir);  // headless capture

    // State shared by screens
    tz::Config& cfg() { return cfg_; }
    void config_changed();          // save and push to services
    const Snapshot& snap() const { return snap_; }
    tz::Cache& cache() { return cache_; }
    tz::HttpClient& http() { return *http_; }
    tz::GeoService* geo() { return geo_.get(); }
    tz::IntelService* intel() { return intel_.get(); }
    GeoIpJobs& geoip_jobs() { return *geoip_; }
    const std::vector<tz::NetInterface>& interfaces();
    void refresh_interfaces();
    bool demo() const { return opts_.demo; }
    int64_t now_s() const;

    int selected() const { return sel_; }
    void select(int hop_index);
    MapView& map_view() { return map_view_; }
    bool& map_auto_fit() { return map_auto_fit_; }
    std::string& draft_target() { return draft_; }

    void start_trace(const std::string& target);
    void stop_trace();
    void retrace();
    void recheck_selected();
    void export_trace();

    void go(ScreenId id);
    void back();
    ScreenId current() const { return cur_; }
    ScreenId last_view() const { return last_view_; }  // Map or List
    void toast(const std::string& msg, lv_color_t color, int ms = 2500);
    void refresh() { dirty_ = true; }

    // Modal one-line editor. done() gets the new text on Enter.
    void edit_text(const std::string& title, const std::string& value, bool secret,
                   std::function<void(const std::string&)> done);

    // Feed one key (the device loop and screenshot scripts both use this).
    void inject(const KeyEvent& e);
    void tick();  // poll the model, expire toasts, redraw if needed

    std::string header_status() const;  // "ICMP · wlan0 · 10 hops"
    bool header_alert() const;
    bool view_key(const KeyEvent& e);   // keys shared by the map and list
    std::string vt_status() const;      // "VT on", "VT off", "VT: invalid key"
    std::string geo_status() const;     // "GeoIP online", "GeoIP offline DB"
    bool show_help = false;

private:
    void open_services();
    void poll_model();
    void render();
    void render_editor(lv_obj_t* layer);
    bool editor_key(const KeyEvent& e);
    void handle_key(const KeyEvent& e);
    Screen* screen(ScreenId id);

    AppOptions opts_;
    std::string cfg_path_;
    tz::Config cfg_;
    tz::Cache cache_;
    std::unique_ptr<tz::HttpClient> http_;
    std::unique_ptr<tz::GeoService> geo_;
    std::unique_ptr<tz::IntelService> intel_;
    std::unique_ptr<tz::TraceModel> model_;
    std::unique_ptr<GeoIpJobs> geoip_;
    std::vector<tz::NetInterface> ifaces_;
    bool ifaces_loaded_ = false;

    Snapshot snap_;
    uint64_t seen_rev_ = ~0ULL;
    bool was_running_ = false;
    int sel_ = -1;
    MapView map_view_;
    bool map_auto_fit_ = true;
    std::string draft_;

    std::vector<std::unique_ptr<Screen>> screens_;
    ScreenId cur_ = ScreenId::NewTrace;
    ScreenId last_view_ = ScreenId::Map;
    std::vector<ScreenId> stack_;
    bool dirty_ = true;

    struct Toast {
        std::string text;
        lv_color_t color;
        uint32_t until = 0;
    } toast_;
    bool exit_hint_ = false;
    bool sel_auto_ = true;
    uint64_t geoip_gen_ = 0;
    uint32_t last_poll_ = 0;
    void render_help(lv_obj_t* scr);
    void save_screenshot();

    struct Editor {
        bool active = false;
        std::string title, value;
        size_t cursor = 0;
        bool secret = false;
        std::function<void(const std::string&)> done;
    } editor_;

    // Hold Esc to exit
    uint32_t esc_down_at_ = 0;
    bool esc_down_ = false;
    bool quit_ = false;
};

std::unique_ptr<Screen> make_new_trace_screen(App& app);
std::unique_ptr<Screen> make_map_screen(App& app);
std::unique_ptr<Screen> make_list_screen(App& app);
std::unique_ptr<Screen> make_detail_screen(App& app);
std::unique_ptr<Screen> make_settings_screen(App& app);
std::unique_ptr<Screen> make_geoip_screen(App& app);

// Sample trace for --demo (Melbourne to London through a flagged hop).
Snapshot demo_snapshot();
void demo_recents(tz::Cache& cache, int64_t now);

// Shared row helpers
lv_color_t latency_color(const tz::Config& cfg, double ms);
std::string place_line(const tz::HopView& h);   // "Chicago, US"
std::string vt_short(const tz::HopView& h);      // "ok", "7", "–"

}  // namespace tzapp
