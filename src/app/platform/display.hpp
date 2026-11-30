#pragma once
#include <string>
#include <vector>

#include "lvgl.h"

namespace tzapp {

constexpr int kScreenW = 320;
constexpr int kScreenH = 170;

// The device framebuffer (/dev/fb0 by default).
lv_display_t* create_fbdev_display(const std::string& device);

// An off-screen 320x170 display for screenshots and tests. Every flush is
// copied into an RGB888 frame that save_png() writes out.
lv_display_t* create_headless_display();
bool save_headless_png(lv_display_t* disp, const std::string& path, std::string* err = nullptr);

// Minimal PNG encoder (8-bit RGB, zlib).
bool write_png_rgb(const std::string& path, int w, int h, const std::vector<uint8_t>& rgb,
                   std::string* err = nullptr);

}  // namespace tzapp
