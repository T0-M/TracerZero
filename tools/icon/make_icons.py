#!/usr/bin/env python3
"""Draw the TracerZero icon (option B, "hop ladder") and the other candidates.

Usage:
  make_icons.py packaging/icons                       # the chosen icon: 256 (Store), 100 and 80 (launcher)
  make_icons.py packaging/icons ne_110m_land.geojson  # also the rejected map/globe candidates + preview
"""
import json, math, sys
from pathlib import Path
from PIL import Image, ImageDraw

S = 256
SS = 4  # supersample
BG = (12, 16, 24)
LAND = (34, 52, 58)
GREEN, YELLOW, ORANGE, MAGENTA = (61, 220, 132), (240, 220, 60), (255, 145, 30), (232, 70, 230)
RED, ACCENT, WHITE = (255, 40, 40), (56, 189, 248), (240, 244, 248)


def canvas(bg=BG, radius=56):
    im = Image.new("RGBA", (S * SS, S * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, S * SS - 1, S * SS - 1], radius * SS, fill=bg)
    return im, d


def finish(im):
    return im.resize((S, S), Image.LANCZOS)


def land(d, gj, proj, color):
    for f in gj["features"]:
        g = f["geometry"]
        polys = [g["coordinates"]] if g["type"] == "Polygon" else g["coordinates"]
        for poly in polys:
            pts = [proj(x, y) for x, y in poly[0]]
            if len(pts) > 2:
                d.polygon(pts, fill=color)


def route(d, pts, cols, w=10, dot=9):
    for (a, b), c in zip(zip(pts, pts[1:]), cols):
        d.line([a, b], fill=c, width=w * SS, joint="curve")
    for p in pts:
        r = dot * SS
        d.ellipse([p[0] - r, p[1] - r, p[0] + r, p[1] + r], fill=WHITE)


def ring(d, p, r, c, w):
    d.ellipse([p[0] - r * SS, p[1] - r * SS, p[0] + r * SS, p[1] + r * SS], outline=c, width=w * SS)


def opt_a(gj):
    """Map tile: world map, coloured route, red threat ring."""
    im, d = canvas()
    # mask land to the rounded square
    lay = Image.new("RGBA", im.size, (0, 0, 0, 0))
    ld = ImageDraw.Draw(lay)
    W = S * SS
    proj = lambda x, y: ((x + 150) / 280.0 * W, (82 - y) / 150.0 * W)
    land(ld, gj, proj, LAND)
    mask = Image.new("L", im.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, S * SS - 1, S * SS - 1], 56 * SS, fill=255)
    im.paste(lay, (0, 0), Image.composite(lay.split()[3], Image.new("L", im.size, 0), mask))
    d = ImageDraw.Draw(im)
    pts = [proj(*p) for p in [(-118, 34), (-87.6, 41.9), (-0.1, 51.5), (37.6, 55.7), (103.8, 1.35)]]
    pts = [(x, y) for x, y in pts]
    route(d, pts, [GREEN, YELLOW, ORANGE, MAGENTA], w=9, dot=9)
    ring(d, pts[2], 22, RED, 6)
    return finish(im)


def opt_b():
    """Hop ladder: stacked hops rising, latency-coloured, last one flagged."""
    im, d = canvas()
    pts = [(56, 200), (100, 160), (136, 168), (172, 112), (204, 64)]
    pts = [(x * SS, y * SS) for x, y in pts]
    route(d, pts, [GREEN, YELLOW, ORANGE, MAGENTA], w=14, dot=13)
    ring(d, pts[-1], 30, RED, 8)
    return finish(im)


def opt_c(gj):
    """Globe: circular orthographic Earth with an arc and threat ring."""
    im, d = canvas(bg=(8, 12, 20))
    cx = cy = S * SS / 2
    R = 96 * SS
    d.ellipse([cx - R, cy - R, cx + R, cy + R], fill=(14, 30, 48), outline=ACCENT, width=4 * SS)
    lon0, lat0 = -40, 25
    def ortho(lon, lat):
        l, p = math.radians(lon - lon0), math.radians(lat)
        p0 = math.radians(lat0)
        cosc = math.sin(p0) * math.sin(p) + math.cos(p0) * math.cos(p) * math.cos(l)
        x = math.cos(p) * math.sin(l)
        y = math.cos(p0) * math.sin(p) - math.sin(p0) * math.cos(p) * math.cos(l)
        return cx + x * R, cy - y * R, cosc
    for f in gj["features"]:
        g = f["geometry"]
        polys = [g["coordinates"]] if g["type"] == "Polygon" else g["coordinates"]
        for poly in polys:
            pr = [ortho(x, y) for x, y in poly[0]]
            if all(c > 0 for _, _, c in pr) and len(pr) > 2:
                d.polygon([(x, y) for x, y, _ in pr], fill=(44, 70, 78))
    pts = [ortho(*p)[:2] for p in [(-118, 34), (-87.6, 41.9), (-0.1, 51.5), (37.6, 55.7)]]
    route(d, pts, [GREEN, ORANGE, MAGENTA], w=9, dot=9)
    ring(d, pts[1], 20, RED, 6)
    return finish(im)


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    chosen = opt_b()
    chosen.save(out / "tracerzero-256.png")
    for size in (100, 80):
        chosen.resize((size, size), Image.LANCZOS).save(out / f"tracerzero-{size}.png")
    if len(sys.argv) < 3:
        return
    gj = json.load(open(sys.argv[2]))
    icons = {"icon-a-map": opt_a(gj), "icon-b-hops": chosen, "icon-c-globe": opt_c(gj)}
    for name, im in icons.items():
        im.save(out / f"{name}.png")
    prev = Image.new("RGBA", (3 * 276 + 20, 276 + 80), (30, 34, 44, 255))
    for i, im in enumerate(icons.values()):
        prev.paste(im, (20 + i * 276, 20), im)
        sm = im.resize((48, 48), Image.LANCZOS)
        prev.paste(sm, (20 + i * 276 + 104, 286), sm)
    prev.save(out / "icon-options.png")


if __name__ == "__main__":
    main()
