#include "display.hpp"

#include <zlib.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

#include "src/drivers/display/fb/lv_linux_fbdev.h"

namespace tzapp {

lv_display_t* create_fbdev_display(const std::string& device) {
    lv_display_t* disp = lv_linux_fbdev_create();
    if (!disp) return nullptr;
    if (lv_linux_fbdev_set_file(disp, device.c_str()) != LV_RESULT_OK) {
        lv_display_delete(disp);
        return nullptr;
    }
    return disp;
}

namespace {

struct Headless {
    std::vector<uint8_t> frame = std::vector<uint8_t>(size_t(kScreenW) * kScreenH * 3);
    std::vector<uint8_t> buf = std::vector<uint8_t>(size_t(kScreenW) * kScreenH * 4);
};

void headless_flush(lv_display_t* disp, const lv_area_t* area, uint8_t* px) {
    auto* h = static_cast<Headless*>(lv_display_get_driver_data(disp));
    const int w = lv_area_get_width(area);
    for (int y = area->y1; y <= area->y2; ++y) {
        for (int x = area->x1; x <= area->x2; ++x) {
            const uint8_t* s = px + (size_t(y - area->y1) * w + (x - area->x1)) * 4;  // B G R A
            uint8_t* d = &h->frame[(size_t(y) * kScreenW + x) * 3];
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
        }
    }
    lv_display_flush_ready(disp);
}

void put_u32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(uint8_t(x >> 24));
    v.push_back(uint8_t(x >> 16));
    v.push_back(uint8_t(x >> 8));
    v.push_back(uint8_t(x));
}

void chunk(std::vector<uint8_t>& out, const char* type, const std::vector<uint8_t>& data) {
    put_u32(out, uint32_t(data.size()));
    size_t start = out.size();
    out.insert(out.end(), type, type + 4);
    out.insert(out.end(), data.begin(), data.end());
    uLong crc = crc32(0, out.data() + start, uInt(out.size() - start));
    put_u32(out, uint32_t(crc));
}

}  // namespace

lv_display_t* create_headless_display() {
    lv_display_t* disp = lv_display_create(kScreenW, kScreenH);
    if (!disp) return nullptr;
    auto* h = new Headless;
    lv_display_set_driver_data(disp, h);
    lv_display_set_color_format(disp, LV_COLOR_FORMAT_XRGB8888);
    lv_display_set_buffers(disp, h->buf.data(), nullptr, uint32_t(h->buf.size()),
                           LV_DISPLAY_RENDER_MODE_FULL);
    lv_display_set_flush_cb(disp, headless_flush);
    lv_display_add_event_cb(
        disp,
        [](lv_event_t* e) {
            auto* d = static_cast<lv_display_t*>(lv_event_get_target(e));
            delete static_cast<Headless*>(lv_display_get_driver_data(d));
        },
        LV_EVENT_DELETE, nullptr);
    return disp;
}

bool save_headless_png(lv_display_t* disp, const std::string& path, std::string* err) {
    auto* h = static_cast<Headless*>(lv_display_get_driver_data(disp));
    if (!h) {
        if (err) *err = "not a headless display";
        return false;
    }
    lv_obj_invalidate(lv_display_get_screen_active(disp));
    lv_refr_now(disp);
    return write_png_rgb(path, kScreenW, kScreenH, h->frame, err);
}

bool write_png_rgb(const std::string& path, int w, int h, const std::vector<uint8_t>& rgb,
                   std::string* err) {
    std::vector<uint8_t> raw;
    raw.reserve(size_t(h) * (size_t(w) * 3 + 1));
    for (int y = 0; y < h; ++y) {
        raw.push_back(0);
        raw.insert(raw.end(), rgb.begin() + size_t(y) * w * 3, rgb.begin() + size_t(y + 1) * w * 3);
    }
    uLongf zlen = compressBound(uLong(raw.size()));
    std::vector<uint8_t> z(zlen);
    if (compress2(z.data(), &zlen, raw.data(), uLong(raw.size()), 9) != Z_OK) {
        if (err) *err = "compress failed";
        return false;
    }
    z.resize(zlen);

    std::vector<uint8_t> out = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'};
    std::vector<uint8_t> ihdr;
    put_u32(ihdr, uint32_t(w));
    put_u32(ihdr, uint32_t(h));
    ihdr.insert(ihdr.end(), {8, 2, 0, 0, 0});
    chunk(out, "IHDR", ihdr);
    chunk(out, "IDAT", z);
    chunk(out, "IEND", {});

    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) {
        if (err) *err = "cannot write " + path + ": " + std::strerror(errno);
        return false;
    }
    bool ok = std::fwrite(out.data(), 1, out.size(), f) == out.size();
    ok = (std::fclose(f) == 0) && ok;
    if (!ok && err) *err = "write failed: " + path;
    return ok;
}

}  // namespace tzapp
