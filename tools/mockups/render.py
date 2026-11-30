#!/usr/bin/env python3
"""Render TracerZero UI mockups at the Cardputer Zero's native 320x170.

Usage: python3 render.py <ne_110m_land.geojson> <out_dir>

Writes <name>.png at native size and <name>@3x.png (nearest-neighbour)
for easier viewing on a desktop. Sample data uses documentation IP ranges
(RFC 5737) and fictional hostnames.
"""
import json
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 320, 170
HEADER = 16
FOOTER = 12

# Palette (dark theme)
BG = (12, 16, 24)
PANEL = (22, 28, 40)
PANEL2 = (32, 40, 56)
TEXT = (226, 232, 240)
DIM = (130, 142, 160)
ACCENT = (56, 189, 248)
OCEAN = (10, 22, 38)
LAND = (34, 52, 58)
COAST = (58, 82, 90)
THREAT = (255, 40, 40)
SUSP = (255, 170, 0)

# Latency buckets (ms upper bound, colour). Last bucket is magenta so it is
# never confused with the red threat ring.
LAT = [(50, (61, 220, 132)), (150, (240, 220, 60)), (250, (255, 145, 30)), (1e9, (232, 70, 230))]


def lat_col(ms):
    for lim, c in LAT:
        if ms < lim:
            return c
    return LAT[-1][1]


def font(size, bold=False):
    name = "Inter-SemiBold.otf" if bold else "Inter-Medium.otf"
    try:
        return ImageFont.truetype(f"/usr/share/fonts/opentype/inter/{name}", size)
    except OSError:
        return ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", size)


def mono(size):
    return ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", size)


F9, F10, F11, F12 = font(9), font(10), font(11), font(12)
B10, B11, B13 = font(10, True), font(11, True), font(13, True)
M9, M10 = mono(9), mono(10)

# Sample trace: Melbourne -> London via the Pacific.
HOPS = [
    dict(n=1, host="router.lan", ip="192.168.1.1", city="Home", cc="AU", lat=-37.81, lon=144.96, ms=2, loss=0, vt=None, priv=True),
    dict(n=2, host="cgnat.example-isp.net", ip="100.64.0.1", city="Melbourne", cc="AU", lat=-37.81, lon=144.96, ms=9, loss=0, vt=None, priv=True),
    dict(n=3, host="core1.mel.example-isp.net", ip="203.0.113.9", city="Melbourne", cc="AU", lat=-37.81, lon=144.96, ms=10, loss=0, vt=0),
    dict(n=4, host="core2.syd.example-isp.net", ip="203.0.113.41", city="Sydney", cc="AU", lat=-33.87, lon=151.21, ms=21, loss=0, vt=0),
    dict(n=5, host=None, ip=None, city=None, cc=None, lat=None, lon=None, ms=None, loss=100, vt=None),
    dict(n=6, host="xe-0.lax.transit.example", ip="198.51.100.17", city="Los Angeles", cc="US", lat=34.05, lon=-118.24, ms=158, loss=0, vt=0),
    dict(n=7, host="ae3.sjc.transit.example", ip="198.51.100.66", city="San Jose", cc="US", lat=37.34, lon=-121.89, ms=165, loss=3, vt=0),
    dict(n=8, host="edge.chi.shadyhost.example", ip="192.0.2.77", city="Chicago", cc="US", lat=41.88, lon=-87.63, ms=211, loss=0, vt=7),
    dict(n=9, host="ae1.iad.cdn.example", ip="192.0.2.10", city="Ashburn", cc="US", lat=39.04, lon=-77.49, ms=228, loss=0, vt=0),
    dict(n=10, host="example.com", ip="192.0.2.200", city="London", cc="GB", lat=51.51, lon=-0.13, ms=292, loss=0, vt=1, susp=True),
]
SELECTED = 8


def base(title_tab, status="ICMP · wlan0 · 10/10 hops"):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # header
    d.rectangle([0, 0, W, HEADER - 1], fill=PANEL)
    x = 3
    for t in ("MAP", "LIST", "GRAPH"):
        on = t == title_tab
        tw = d.textlength(t, font=B10) + 8
        if on:
            d.rounded_rectangle([x, 2, x + tw, HEADER - 3], radius=3, fill=ACCENT)
        d.text((x + 4, 2), t, font=B10, fill=BG if on else DIM)
        x += tw + 2
    d.text((x + 4, 2), "› example.com", font=B10, fill=TEXT)
    sw = d.textlength(status, font=F9)
    d.text((W - sw - 4, 3), status, font=F9, fill=DIM)
    return img, d


def footer(d, hints):
    d.rectangle([0, H - FOOTER, W, H], fill=PANEL)
    x = 4
    for k, label in hints:
        kw = d.textlength(k, font=B10) + 6
        d.rounded_rectangle([x, H - FOOTER + 1, x + kw, H - 2], radius=2, fill=PANEL2)
        d.text((x + 3, H - FOOTER), k, font=B10, fill=TEXT)
        x += kw + 3
        d.text((x, H - FOOTER + 1), label, font=F9, fill=DIM)
        x += d.textlength(label, font=F9) + 8


def save(img, out, name):
    img.save(out / f"{name}.png")
    img.resize((W * 3, H * 3), Image.NEAREST).save(out / f"{name}@3x.png")


# ---------------------------------------------------------------- map view
def render_map(land, out):
    img, d = base("MAP")
    top, bot = HEADER, H - FOOTER
    mh = bot - top
    lon0, lon1, lat0, lat1 = 122.0, 374.0, -52.0, 66.0  # Pacific-centred window

    def proj(lat, lon):
        if lon < 60:
            lon += 360
        x = (lon - lon0) / (lon1 - lon0) * W
        y = top + (lat1 - lat) / (lat1 - lat0) * mh
        return x, y

    d.rectangle([0, top, W, bot], fill=OCEAN)
    # graticule
    for g in range(-60, 91, 30):
        _, y = proj(g, 180)
        d.line([0, y, W, y], fill=(18, 32, 50))
    for g in range(150, 361, 30):
        x = (g - lon0) / (lon1 - lon0) * W
        d.line([x, top, x, bot], fill=(18, 32, 50))
    # land: draw each polygon at its own longitude and shifted +360
    for feat in land["features"]:
        geom = feat["geometry"]
        polys = geom["coordinates"] if geom["type"] == "MultiPolygon" else [geom["coordinates"]]
        for poly in polys:
            ring = poly[0]
            for shift in (0, 360):
                pts = []
                for lon, lat in ring:
                    L = lon + shift
                    x = (L - lon0) / (lon1 - lon0) * W
                    y = top + (lat1 - lat) / (lat1 - lat0) * mh
                    pts.append((x, y))
                xs = [p[0] for p in pts]
                if max(xs) < 0 or min(xs) > W:
                    continue
                d.polygon(pts, fill=LAND, outline=COAST)
    d.rectangle([0, 0, W, top - 1], fill=PANEL)
    img2, d = img, ImageDraw.Draw(img)
    # re-draw header on top (land may overdraw)
    hdr, _ = base("MAP")
    img.paste(hdr.crop((0, 0, W, HEADER)), (0, 0))

    pts = [(h, proj(h["lat"], h["lon"])) for h in HOPS if h["lat"] is not None]
    # segments
    prev = None
    gap = False
    for h in HOPS:
        if h["lat"] is None:
            gap = True
            continue
        p = proj(h["lat"], h["lon"])
        if prev is not None and (abs(p[0] - prev[1][0]) + abs(p[1] - prev[1][1])) > 0.5:
            c = lat_col(h["ms"])
            if gap:  # dashed line across unknown hop
                x0, y0 = prev[1]
                x1, y1 = p
                n = 24
                for i in range(0, n, 2):
                    a, b = i / n, (i + 1) / n
                    d.line([x0 + (x1 - x0) * a, y0 + (y1 - y0) * a, x0 + (x1 - x0) * b, y0 + (y1 - y0) * b], fill=c, width=2)
            else:
                d.line([prev[1], p], fill=c, width=2)
        prev = (h, p)
        gap = False
    # nodes
    for h, (x, y) in pts:
        if h.get("priv") and h["n"] != 1:
            continue
        r = 2.5
        d.ellipse([x - r, y - r, x + r, y + r], fill=TEXT, outline=BG)
        if h["vt"] and h["vt"] >= 3:
            R = 6
            d.ellipse([x - R, y - R, x + R, y + R], outline=THREAT, width=2)
        elif h.get("susp"):
            R = 6
            d.ellipse([x - R, y - R, x + R, y + R], outline=SUSP, width=1)
        if h["n"] == SELECTED:
            R = 9
            d.ellipse([x - R, y - R, x + R, y + R], outline=ACCENT, width=1)
    # labels
    for h, (x, y) in pts:
        if h["n"] in (1, 6, 8, 10):
            lbl = {1: "MEL", 6: "LAX", 8: "CHI", 10: "LON"}[h["n"]]
            tx = x - 22 if h["n"] == 10 else x + 5
            d.text((tx, y - 13), lbl, font=F9, fill=DIM)
    # info chip for the selected hop
    h = HOPS[SELECTED - 1]
    cx, cy, cw, ch = W - 160, bot - 34, 156, 30
    d.rounded_rectangle([cx, cy, cx + cw, cy + ch], radius=4, fill=(14, 20, 30), outline=THREAT)
    d.text((cx + 5, cy + 2), f"#{h['n']}  {h['ip']}", font=B11, fill=TEXT)
    d.text((cx + cw - 40, cy + 2), f"{h['ms']} ms", font=B11, fill=lat_col(h["ms"]))
    d.text((cx + 5, cy + 16), f"{h['city']}, {h['cc']}", font=F9, fill=DIM)
    d.text((cx + 78, cy + 16), "VT 7/94 flag", font=B10, fill=THREAT)
    # legend
    lx, ly = 8, top + 5
    d.rounded_rectangle([lx - 4, ly - 2, lx + 60, ly + 46], radius=3, fill=(14, 20, 30))
    for i, (lim, c) in enumerate(LAT):
        label = ["<50", "<150", "<250", "250+"][i] + " ms"
        d.line([lx, ly + 5 + i * 11, lx + 12, ly + 5 + i * 11], fill=c, width=2)
        d.text((lx + 16, ly + i * 11), label, font=F9, fill=DIM)
    footer(d, [("↑↓", "hop"), ("+/-", "zoom"), ("F", "fit"), ("↵", "details"), ("S", "setup")])
    save(img, out, "01-map")


# ---------------------------------------------------------------- list view
def render_list(out):
    img, d = base("LIST")
    y = HEADER + 1
    cols = [(4, "#"), (20, "HOST / IP"), (196, "MS"), (230, "LOSS"), (266, "CC"), (290, "VT")]
    for x, t in cols:
        d.text((x, y), t, font=B10, fill=DIM)
    y += 12
    d.line([0, y, W, y], fill=PANEL2)
    rh = 11.6
    for i, h in enumerate(HOPS):
        ry = y + 1 + i * rh
        sel = h["n"] == SELECTED
        if sel:
            d.rectangle([0, ry, W, ry + rh - 1], fill=(30, 52, 72))
        d.text((4, ry), str(h["n"]), font=M9, fill=DIM)
        if h["ip"] is None:
            d.text((20, ry), "* * *  no reply", font=F10, fill=DIM)
            d.text((230, ry), "100%", font=M9, fill=(232, 70, 230))
            continue
        name = h["host"] if not sel else h["host"]
        if len(name) > 28:
            name = name[:27] + "…"
        d.text((20, ry), name, font=F10, fill=TEXT)
        c = lat_col(h["ms"])
        d.rectangle([190, ry + 3, 192, ry + 8], fill=c)
        d.text((196, ry), f"{h['ms']:>3}", font=M9, fill=c)
        d.text((230, ry), f"{h['loss']}%", font=M9, fill=TEXT if h["loss"] else DIM)
        d.text((266, ry), h["cc"], font=M9, fill=DIM)
        if h["vt"] is None:
            d.text((290, ry), "—", font=M9, fill=DIM)
        elif h["vt"] >= 3:
            d.ellipse([290, ry + 1, 299, ry + 10], outline=THREAT, width=2)
            d.text((303, ry), "7", font=M9, fill=THREAT)
        elif h.get("susp"):
            d.ellipse([290, ry + 1, 299, ry + 10], outline=SUSP, width=1)
            d.text((303, ry), "1", font=M9, fill=SUSP)
        else:
            d.text((290, ry), "ok", font=M9, fill=(61, 220, 132))
    footer(d, [("↑↓", "hop"), ("↵", "details"), ("R", "retrace"), ("E", "export"), ("Tab", "view")])
    save(img, out, "02-list")


# ---------------------------------------------------------------- detail
def render_detail(out):
    img, d = base("LIST")
    h = HOPS[SELECTED - 1]
    d.rectangle([0, HEADER, W, H - FOOTER], fill=BG)
    d.rounded_rectangle([3, HEADER + 3, W - 4, H - FOOTER - 3], radius=4, fill=PANEL, outline=THREAT)
    x, y = 9, HEADER + 6
    d.ellipse([x, y + 1, x + 11, y + 12], outline=THREAT, width=2)
    d.text((x + 16, y), f"Hop {h['n']} · {h['host']}", font=B11, fill=TEXT)
    y += 16
    rows = [
        ("IP", h["ip"]),
        ("ASN", "AS64500 Shady Hosting LLC"),
        ("Location", "Chicago, IL, US  41.88, -87.63"),
        ("RTT", "min 204  avg 211  max 223  jit 6"),
        ("Loss", "0% (0/30)"),
    ]
    for k, v in rows:
        d.text((x, y), k, font=F9, fill=DIM)
        d.text((x + 52, y), v, font=F10, fill=TEXT)
        y += 12
    y += 2
    d.line([x, y, W - 10, y], fill=PANEL2)
    y += 3
    d.text((x, y), "VirusTotal", font=B10, fill=THREAT)
    d.text((x + 60, y), "7 malicious · 2 suspicious · 85 clean", font=F10, fill=TEXT)
    y += 12
    d.text((x + 60, y), "IP flagged · checked 2 min ago · cached 24h", font=F9, fill=DIM)
    footer(d, [("V", "re-check"), ("C", "copy IP"), ("W", "whois"), ("Esc", "back")])
    save(img, out, "03-detail")


# ---------------------------------------------------------------- settings
def render_settings(out):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, HEADER - 1], fill=PANEL)
    d.text((5, 2), "SETTINGS", font=B10, fill=ACCENT)
    d.text((70, 2), "› Trace", font=B10, fill=TEXT)
    cats = ["Trace", "Network", "Threat intel", "GeoIP data", "Map & colours", "Display", "About"]
    y = HEADER + 3
    for i, c in enumerate(cats):
        on = i == 0
        if on:
            d.rounded_rectangle([3, y - 1, 90, y + 12], radius=3, fill=PANEL2)
        d.text((8, y), c, font=F10, fill=TEXT if on else DIM)
        y += 15
    d.line([94, HEADER, 94, H - FOOTER], fill=PANEL2)
    items = [
        ("Interface", "wlan0  192.168.1.23"),
        ("Protocol", "ICMP  ‹ UDP · TCP ›"),
        ("Dest. port", "33434 (UDP) / 443 (TCP)"),
        ("Max hops", "30"),
        ("Probes / hop", "3"),
        ("Timeout", "1000 ms"),
        ("IP version", "Auto (prefer IPv4)"),
        ("Reverse DNS", "On"),
        ("Continuous", "Off (mtr-style)"),
    ]
    y = HEADER + 3
    for i, (k, v) in enumerate(items):
        sel = i == 1
        if sel:
            d.rectangle([95, y - 1, W, y + 11], fill=(30, 52, 72))
        d.text((100, y), k, font=F10, fill=TEXT if sel else DIM)
        d.text((180, y), v, font=F10, fill=ACCENT if sel else TEXT)
        y += 13
    footer(d, [("↑↓", "item"), ("←→", "change"), ("↵", "edit"), ("Esc", "save & back")])
    save(img, out, "04-settings")


# ---------------------------------------------------------------- geoip
def render_geo(out):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, HEADER - 1], fill=PANEL)
    d.text((5, 2), "SETTINGS", font=B10, fill=ACCENT)
    d.text((70, 2), "› GeoIP data", font=B10, fill=TEXT)
    y = HEADER + 4
    d.text((6, y), "Source", font=F10, fill=DIM)
    d.text((70, y), "DB-IP Lite (free, no account)  ‹ MaxMind ›", font=F10, fill=TEXT)
    y += 16
    dbs = [
        ("City", "2026-11", "131 MB", "installed", (61, 220, 132)),
        ("ASN", "2026-11", "9 MB", "downloading", ACCENT),
        ("Country", "—", "7 MB", "not needed", DIM),
    ]
    for name, ver, size, st, c in dbs:
        sel = name == "ASN"
        d.rounded_rectangle([4, y, W - 5, y + 26], radius=4, fill=PANEL2 if sel else PANEL)
        d.text((10, y + 2), name, font=B11, fill=TEXT)
        d.text((70, y + 3), f"{ver}  ·  {size}", font=F10, fill=DIM)
        d.text((W - 10 - d.textlength(st, font=F10), y + 3), st, font=F10, fill=c)
        if sel:
            d.rounded_rectangle([10, y + 17, W - 50, y + 22], radius=2, fill=BG)
            d.rounded_rectangle([10, y + 17, 10 + (W - 60) * 0.63, y + 22], radius=2, fill=ACCENT)
            d.text((W - 44, y + 14), "63%", font=F9, fill=TEXT)
        y += 30
    d.text((6, y + 1), "Auto-update monthly: On   ·   Data: CC BY 4.0 db-ip.com", font=F9, fill=DIM)
    footer(d, [("D", "download"), ("U", "update all"), ("X", "delete"), ("Esc", "back")])
    save(img, out, "05-geoip")


# ---------------------------------------------------------------- new trace
def render_target(out):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, HEADER - 1], fill=PANEL)
    d.text((5, 2), "TRACERZERO", font=B10, fill=ACCENT)
    st = "wlan0 · ICMP · VT on · GeoIP ok"
    d.text((W - 4 - d.textlength(st, font=F9), 3), st, font=F9, fill=DIM)
    y = HEADER + 8
    d.text((8, y), "Trace to", font=F10, fill=DIM)
    y += 13
    d.rounded_rectangle([6, y, W - 7, y + 20], radius=4, fill=PANEL, outline=ACCENT)
    d.text((12, y + 3), "example.com", font=B13, fill=TEXT)
    cx = 12 + d.textlength("example.com", font=B13) + 1
    d.line([cx, y + 4, cx, y + 16], fill=ACCENT, width=1)
    y += 28
    d.text((8, y), "Recent", font=F10, fill=DIM)
    y += 13
    for i, (t, info) in enumerate([("1.1.1.1", "8 hops · 14 ms · today"), ("github.com", "13 hops · 182 ms · yesterday"), ("bbc.co.uk", "16 hops · 291 ms · 3 days ago")]):
        d.text((12, y), t, font=F11, fill=TEXT)
        d.text((120, y + 1), info, font=F10, fill=DIM)
        y += 14
    footer(d, [("↵", "trace"), ("↑↓", "recent"), ("Tab", "interface"), ("S", "setup")])
    save(img, out, "00-new-trace")


def main():
    land = json.load(open(sys.argv[1]))
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    render_target(out)
    render_map(land, out)
    render_list(out)
    render_detail(out)
    render_settings(out)
    render_geo(out)


if __name__ == "__main__":
    main()
