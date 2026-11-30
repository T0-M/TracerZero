#include <algorithm>
#include "widgets.hpp"

#include <cmath>
#include <cstdio>

namespace tzapp {

lv_obj_t* make_box(lv_obj_t* parent, int x, int y, int w, int h, lv_color_t bg, int radius, lv_opa_t opa) {
    lv_obj_t* o = lv_obj_create(parent);
    lv_obj_remove_style_all(o);
    lv_obj_set_pos(o, x, y);
    lv_obj_set_size(o, w, h);
    lv_obj_set_style_bg_color(o, bg, 0);
    lv_obj_set_style_bg_opa(o, opa, 0);
    lv_obj_set_style_radius(o, radius, 0);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_CLICKABLE);
    return o;
}

void set_border(lv_obj_t* obj, lv_color_t color, int width) {
    lv_obj_set_style_border_color(obj, color, 0);
    lv_obj_set_style_border_width(obj, width, 0);
    lv_obj_set_style_border_opa(obj, LV_OPA_COVER, 0);
}

lv_obj_t* make_label(lv_obj_t* parent, const lv_font_t* font, lv_color_t color, const std::string& text,
                     int x, int y, int w, lv_text_align_t align) {
    lv_obj_t* l = lv_label_create(parent);
    lv_obj_remove_style_all(l);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, color, 0);
    lv_obj_set_style_text_align(l, align, 0);
    if (w > 0) {
        lv_obj_set_width(l, w);
        lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_DOTS);
        lv_obj_set_height(l, lv_font_get_line_height(font));
    }
    lv_label_set_text(l, text.c_str());
    lv_obj_set_pos(l, x, y);
    return l;
}

lv_obj_t* make_ring(lv_obj_t* parent, int cx, int cy, int d, lv_color_t color, int width) {
    lv_obj_t* o = make_box(parent, cx - d / 2, cy - d / 2, d, d, color, LV_RADIUS_CIRCLE, LV_OPA_TRANSP);
    set_border(o, color, width);
    return o;
}

void build_header(lv_obj_t* scr, const HeaderInfo& h) {
    const Theme& t = theme();
    lv_obj_t* bar = make_box(scr, 0, 0, 320, kHeaderH, t.panel);
    int x = 4;
    if (h.tab >= 0) {
        const char* tabs[] = {"MAP", "LIST"};
        for (int i = 0; i < 2; ++i) {
            lv_point_t sz;
            lv_text_get_size(&sz, tabs[i], &tz_font_11, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
            if (i == h.tab) {
                make_box(bar, x - 3, 2, sz.x + 6, 12, t.accent, 4);
                make_label(bar, &tz_font_11, t.bg, tabs[i], x, 1);
            } else {
                make_label(bar, &tz_font_11, t.dim, tabs[i], x, 1);
            }
            x += sz.x + 10;
        }
    } else {
        lv_point_t sz;
        lv_text_get_size(&sz, h.title.c_str(), &tz_font_11, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
        make_label(bar, &tz_font_11, t.accent, h.title, x, 1);
        x += sz.x + 10;
    }
    int right_w = 0;
    if (!h.right.empty()) {
        lv_point_t sz;
        lv_text_get_size(&sz, h.right.c_str(), &tz_font_9, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
        right_w = std::min<int>(sz.x, 150);
        make_label(bar, &tz_font_9, h.right_alert ? t.threat : t.dim, h.right, 316 - right_w, 3, right_w,
                   LV_TEXT_ALIGN_RIGHT);
    }
    if (!h.crumb.empty()) {
        int w = 316 - right_w - 6 - x;
        if (w > 20) make_label(bar, &tz_font_11, t.text, "› " + h.crumb, x, 1, w);
    }
}

void build_footer(lv_obj_t* scr, const std::vector<Hint>& hints) {
    const Theme& t = theme();
    lv_obj_t* bar = make_box(scr, 0, 170 - kFooterH, 320, kFooterH, t.panel);
    int x = 3;
    for (const auto& hint : hints) {
        lv_point_t ks, ls;
        lv_text_get_size(&ks, hint.key.c_str(), &tz_font_9, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
        lv_text_get_size(&ls, hint.label.c_str(), &tz_font_9, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
        if (x + ks.x + 6 + ls.x > 318) break;
        make_box(bar, x, 1, ks.x + 6, 10, t.key_bg, 2);
        make_label(bar, &tz_font_9, t.text, hint.key, x + 3, 0);
        x += ks.x + 9;
        make_label(bar, &tz_font_9, t.dim, hint.label, x, 0);
        x += ls.x + 8;
    }
}

std::string fmt_ms(double ms) {
    if (!(ms >= 0) || std::isnan(ms)) return "—";
    char b[32];
    if (ms < 10) std::snprintf(b, sizeof(b), "%.1f", ms);
    else std::snprintf(b, sizeof(b), "%.0f", ms);
    return b;
}

std::string ellipsize_middle(const std::string& s, size_t max) {
    if (s.size() <= max || max < 5) return s;
    size_t keep = max - 3;
    return s.substr(0, keep - keep / 2) + "..." + s.substr(s.size() - keep / 2);
}

std::string mask_secret(const std::string& s) {
    if (s.empty()) return "not set";
    if (s.size() <= 4) return std::string(s.size(), '*');
    return std::string(8, '*') + s.substr(s.size() - 4);
}

std::string ago(int64_t t, int64_t now) {
    if (t <= 0) return "";
    int64_t d = now - t;
    if (d < 60) return "just now";
    if (d < 3600) return std::to_string(d / 60) + " min ago";
    if (d < 86400) return std::to_string(d / 3600) + " h ago";
    if (d < 2 * 86400) return "yesterday";
    return std::to_string(d / 86400) + " days ago";
}

}  // namespace tzapp
