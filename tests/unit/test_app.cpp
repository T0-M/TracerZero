// Drives the real UI on a headless display with the demo trace.
#include <cstdlib>

#include "app.hpp"
#include "display.hpp"
#include "tz_test.hpp"

using namespace tzapp;

namespace {
struct Ui {
    Ui() {
        lv_init();
        disp = create_headless_display();
        AppOptions o;
        o.demo = true;
        app = new App(o);
        app->tick();
    }
    lv_display_t* disp;
    App* app;
};
Ui& ui() {
    static Ui u;
    return u;
}
void tap(App& a, KeyEvent e) {
    a.inject(e);
    e.pressed = false;
    a.inject(e);
    a.tick();
}
void tap(App& a, Key k) { tap(a, KeyEvent::of(k)); }
void type(App& a, char c) { tap(a, KeyEvent::chr(c)); }
}  // namespace

TEST(app_navigation_with_bare_dpad_keys) {
    App& a = *ui().app;
    a.go(ScreenId::List);
    a.select(0);
    type(a, 'x');  // bare X = down outside text entry
    type(a, 'x');
    CHECK_EQ(a.selected(), 2);
    type(a, 'f');
    CHECK_EQ(a.selected(), 1);
    tap(a, Key::Tab);
    CHECK(a.current() == ScreenId::Map);
    tap(a, Key::Down);  // map skips the silent hop 5
    tap(a, Key::Down);
    tap(a, Key::Down);
    CHECK_EQ(a.selected(), 5);
    tap(a, Key::Enter);
    CHECK(a.current() == ScreenId::Detail);
    tap(a, Key::Esc);
    CHECK(a.current() == ScreenId::Map);
}

TEST(app_map_zoom_pan_fit) {
    App& a = *ui().app;
    a.go(ScreenId::Map);
    type(a, 'g');
    double s0 = a.map_view().scale;
    type(a, '+');
    type(a, '+');
    CHECK(a.map_view().scale > s0 * 2);
    CHECK(!a.map_auto_fit());
    double lon = a.map_view().clon;
    type(a, 'c');  // pan right
    CHECK(a.map_view().clon > lon);
    tap(a, Key::PageDown);
    type(a, 'g');
    CHECK(a.map_auto_fit());
    a.tick();
    CHECK_NEAR(a.map_view().scale, s0, 1e-9);
}

TEST(app_new_trace_typing_keeps_letters) {
    App& a = *ui().app;
    a.go(ScreenId::NewTrace);
    a.draft_target().clear();
    a.go(ScreenId::Map);
    a.go(ScreenId::NewTrace);
    for (char c : std::string("fxzc.net")) type(a, c);  // d-pad letters are text here
    CHECK_EQ(a.draft_target(), std::string("fxzc.net"));
    tap(a, Key::Backspace);
    CHECK_EQ(a.draft_target(), std::string("fxzc.ne"));
    tap(a, Key::Enter);
    CHECK(a.current() == ScreenId::Map || a.current() == ScreenId::List);
}

TEST(app_settings_change_and_editor) {
    App& a = *ui().app;
    a.go(ScreenId::Settings);
    tap(a, Key::Right);  // into the Trace items
    tap(a, Key::Down);   // Protocol
    tap(a, Key::Right);
    CHECK(a.cfg().trace.proto == tz::Protocol::Udp);
    tap(a, Key::Left);
    CHECK(a.cfg().trace.proto == tz::Protocol::Icmp);
    tap(a, Key::Esc);  // back to categories
    tap(a, Key::Down);
    tap(a, Key::Down);  // Threat intel
    tap(a, Key::Right);
    tap(a, Key::Down);  // API key
    tap(a, Key::Enter);
    for (int i = 0; i < 80; ++i) tap(a, Key::Backspace);
    for (char c : std::string("abc123")) type(a, c);
    tap(a, Key::Enter);
    CHECK_EQ(a.cfg().intel.api_key, std::string("abc123"));
    tap(a, Key::Esc);
    tap(a, Key::Esc);
    CHECK(a.current() != ScreenId::Settings);
}

TEST(app_renders_every_screen) {
    App& a = *ui().app;
    std::string dir = std::string(TZ_TEST_DATA) + "/shots";
    for (auto id : {ScreenId::NewTrace, ScreenId::Map, ScreenId::List, ScreenId::Detail, ScreenId::Settings,
                    ScreenId::GeoIp}) {
        a.go(id);
        a.tick();
        std::string err;
        CHECK(save_headless_png(ui().disp, dir + "-" + std::to_string(int(id)) + ".png", &err));
    }
}
