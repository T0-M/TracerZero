#include "theme.hpp"

namespace tzapp {

namespace {
Theme make_dark() {
    Theme t;
    t.bg = rgb(0x0C1018);
    t.panel = rgb(0x161C28);
    t.panel2 = rgb(0x202838);
    t.sel = rgb(0x1E3446);
    t.text = rgb(0xE2E8F0);
    t.dim = rgb(0x828EA0);
    t.accent = rgb(0x38BDF8);
    t.ocean = rgb(0x0A1626);
    t.land = rgb(0x22343A);
    t.coast = rgb(0x3A525A);
    t.threat = rgb(0xFF2828);
    t.susp = rgb(0xFFAA00);
    t.good = rgb(0x3DDC84);
    t.key_bg = rgb(0x283244);
    return t;
}
Theme make_contrast() {
    Theme t;
    t.bg = rgb(0x000000);
    t.panel = rgb(0x0A0A0A);
    t.panel2 = rgb(0x1A1A1A);
    t.sel = rgb(0x003B5C);
    t.text = rgb(0xFFFFFF);
    t.dim = rgb(0xC0C0C0);
    t.accent = rgb(0x4FD2FF);
    t.ocean = rgb(0x000000);
    t.land = rgb(0x2A2A2A);
    t.coast = rgb(0x808080);
    t.threat = rgb(0xFF3030);
    t.susp = rgb(0xFFB000);
    t.good = rgb(0x40FF90);
    t.key_bg = rgb(0x333333);
    return t;
}
Theme g_themes[2] = {make_dark(), make_contrast()};
int g_index = 0;
}  // namespace

const Theme& theme() { return g_themes[g_index]; }
void set_theme(int index) { g_index = (index == 1) ? 1 : 0; }

}  // namespace tzapp
