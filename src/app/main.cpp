// TracerZero: visual traceroute for the M5Stack Cardputer Zero.
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "app.hpp"
#include "display.hpp"
#include "lvgl.h"

namespace {

uint32_t tick_ms() {
    using namespace std::chrono;
    static const auto t0 = steady_clock::now();
    return uint32_t(duration_cast<milliseconds>(steady_clock::now() - t0).count());
}

void usage() {
    std::puts(
        "usage: tracerzero [options]\n"
        "  --trace TARGET     start tracing TARGET right away\n"
        "  --config PATH      config file (default ~/.config/tracerzero/config.json)\n"
        "  --fb DEVICE        framebuffer (default /dev/fb0)\n"
        "  --input DEVICE     keyboard event device (default: scan /dev/input)\n"
        "  --demo             sample data, no network lookups\n"
        "  --screenshot DIR   render every screen to DIR/*.png without a display and exit\n"
        "  --version");
}

}  // namespace

int main(int argc, char** argv) {
    tzapp::AppOptions o;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "tracerzero: %s needs a value\n", a.c_str());
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--trace") o.trace = next();
        else if (a == "--config") o.config_path = next();
        else if (a == "--fb") o.fb = next();
        else if (a == "--input") o.input = next();
        else if (a == "--demo") o.demo = true;
        else if (a == "--screenshot") o.screenshot_dir = next();
        else if (a == "--version") {
            std::printf("tracerzero %s\n", TZ_VERSION);
            return 0;
        } else if (a == "-h" || a == "--help") {
            usage();
            return 0;
        } else {
            std::fprintf(stderr, "tracerzero: unknown option %s\n", a.c_str());
            usage();
            return 2;
        }
    }
    if (geteuid() == 0)
        std::fprintf(stderr, "tracerzero: running as root is not needed (and not allowed in the Store)\n");

    lv_init();
    lv_tick_set_cb(tick_ms);
    lv_display_t* disp = o.screenshot_dir.empty() ? tzapp::create_fbdev_display(o.fb) : tzapp::create_headless_display();
    if (!disp) {
        std::fprintf(stderr, "tracerzero: cannot open display %s\n", o.fb.c_str());
        return 1;
    }
    int rc;
    {
        tzapp::App app(o);
        rc = o.screenshot_dir.empty() ? app.run() : app.screenshots(o.screenshot_dir);
    }
    lv_display_delete(disp);
    lv_deinit();
    return rc;
}
