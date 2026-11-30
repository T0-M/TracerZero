#pragma once
#include <string>
#include <vector>

#include "lvgl.h"
#include "theme.hpp"

namespace tzapp {

struct Hint {
    std::string key, label;
};

struct HeaderInfo {
    int tab = -1;            // 0 MAP, 1 LIST (-1 = no tabs, show title)
    std::string title;       // e.g. "TRACERZERO", "SETTINGS"
    std::string crumb;       // shown after "›"
    std::string right;       // status on the right
    bool right_alert = false;
};

// A plain object with no theme styles (no padding, border or scrolling).
lv_obj_t* make_box(lv_obj_t* parent, int x, int y, int w, int h, lv_color_t bg, int radius = 0,
                   lv_opa_t opa = LV_OPA_COVER);
void set_border(lv_obj_t* obj, lv_color_t color, int width);

// w = 0 sizes the label to its text; otherwise long text ends in "…".
lv_obj_t* make_label(lv_obj_t* parent, const lv_font_t* font, lv_color_t color, const std::string& text,
                     int x, int y, int w = 0, lv_text_align_t align = LV_TEXT_ALIGN_LEFT);

// A circle outline (threat / selection rings) centred on (cx, cy).
lv_obj_t* make_ring(lv_obj_t* parent, int cx, int cy, int diameter, lv_color_t color, int width);

void build_header(lv_obj_t* scr, const HeaderInfo& h);
void build_footer(lv_obj_t* scr, const std::vector<Hint>& hints);

// Text helpers
std::string fmt_ms(double ms);           // "211", "1.5", "—"
std::string ellipsize_middle(const std::string& s, size_t max);
std::string mask_secret(const std::string& s);  // "••••••••c0ff"
std::string ago(int64_t unix_s, int64_t now_s);

}  // namespace tzapp
