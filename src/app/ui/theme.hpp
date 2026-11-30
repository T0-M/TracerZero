#pragma once
#include "lvgl.h"

extern "C" {
LV_FONT_DECLARE(tz_font_9)
LV_FONT_DECLARE(tz_font_10)
LV_FONT_DECLARE(tz_font_11)
LV_FONT_DECLARE(tz_font_12b)
LV_FONT_DECLARE(tz_font_14b)
}

namespace tzapp {

constexpr int kHeaderH = 16;
constexpr int kFooterH = 12;
constexpr int kContentY = kHeaderH;
constexpr int kContentH = 170 - kHeaderH - kFooterH;  // 142

struct Theme {
    lv_color_t bg, panel, panel2, sel, text, dim, accent, ocean, land, coast, threat, susp, good, key_bg;
};

const Theme& theme();
void set_theme(int index);  // 0 dark, 1 high contrast

inline lv_color_t rgb(uint32_t c) { return lv_color_hex(c); }

}  // namespace tzapp
