#!/bin/sh
# Regenerates the LVGL fonts in src/app/assets/fonts from Inter (SIL OFL 1.1).
#   npm install lv_font_conv@1.5.3 && PATH=$PATH:node_modules/.bin tools/fonts/make_fonts.sh
# Inter: Debian package fonts-inter, or https://rsms.me/inter/
set -e
cd "$(dirname "$0")/../.."
INTER=${INTER_DIR:-/usr/share/fonts/opentype/inter}
OUT=src/app/assets/fonts
# ASCII, degree, middle dot, em dash, ellipsis, single guillemets, arrows, return, erase-left
RANGE=0x20-0x7E,0xB0,0xB7,0x2014,0x2026,0x2039-0x203A,0x2190-0x2193,0x21B5,0x232B
gen() { # name file size
  lv_font_conv --no-compress --no-prefilter --bpp 4 --size "$3" --format lvgl \
    --font "$INTER/$2" -r "$RANGE" --lv-include lvgl.h --lv-font-name "$1" -o "$OUT/$1.c"
}
gen tz_font_9   Inter-Medium.otf   9
gen tz_font_10  Inter-Medium.otf   10
gen tz_font_11  Inter-Medium.otf   11
gen tz_font_12b Inter-SemiBold.otf 12
gen tz_font_14b Inter-SemiBold.otf 14
