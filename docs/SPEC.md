# TracerZero spec (v0.1 draft)

TracerZero is a visual traceroute for the M5Stack Cardputer Zero. It is a modern take on the classic map-based traceroute tools. You get a world map of the route, lines coloured by latency, GeoIP and ASN details for each hop, and optional VirusTotal checks that put a red ring on any flagged hop.

## 1. Target platform

| | |
|---|---|
| Device | Cardputer Zero (Raspberry Pi CM0, 4x Cortex-A53 @ 1 GHz, 512 MB RAM) |
| Screen | 320 x 170, ST7789v3, keyboard only (no touch) |
| OS | Cardputer Zero image (Debian-based, arm64) |
| Stack | C++17, LVGL 9.5, CMake, based on `CardputerZero/Template` (SDL2 desktop preview, framebuffer on device) |
| Runtime libs | `libcurl`, `libmaxminddb`, `libsqlite3` (declared as Debian `Depends`) |
| Package | arm64 `.deb` published to the Store with `czdev publish` |
| Privilege | **Never runs as root** (a Store rule) |

## 2. Screens

The mockups are in `docs/mockups/`. Each one exists at native 320x170 and as an `@3x` copy for viewing.

Every screen has a 16 px header (view tabs, target, status) and a 12 px footer that shows the key hints for that screen. That leaves 142 px for content. **To check on the device:** whether the system status bar (20 px) shows over full-screen apps. If it does, the header gets folded into it.

| # | Screen | Purpose |
|---|---|---|
| 00 | New trace | Target input (hostname or IP), recent targets, shortcut to choose the interface |
| 01 | Map | World map, route polyline, hop markers, selected-hop chip, latency legend |
| 02 | List | Table with one row per hop: #, host/IP, avg ms, loss, country, VirusTotal |
| 03 | Hop detail | IP, rDNS, ASN/org, city/country/coordinates, RTT min/avg/max/jitter, loss, VirusTotal breakdown |
| 04 | Settings | Category list on the left, editable items on the right |
| 05 | GeoIP data | Download, update and delete GeoIP databases, with progress |
| — | Graph (v1.1) | Latency per hop, current vs average, with error bars (like the classic graph view) |

### Map rules
- Equirectangular projection. The default view fits the route automatically with padding, and wraps across the antimeridian (Pacific-centred when the route crosses it).
- **Segment colour = the average RTT of the hop at the far end.** Default buckets: green < 50 ms, yellow < 150 ms, orange < 250 ms, magenta 250+ ms. The thresholds can be changed. Magenta is used for the top bucket so it never clashes with the red threat ring. There is a colour-blind-safe palette option.
- **Threat ring:** a red ring if VirusTotal `malicious >= threshold` (default 1, configurable) for the hop's IP *or* its rDNS domain. An amber ring if it's only `suspicious`.
- Hops that don't reply (`* * *`) get no marker. The segment across the gap is dashed.
- Private and CGNAT hops (RFC 1918, 100.64/10, link-local) are placed at the **home location**. That is set in settings, or auto-detected from the public IP's GeoIP. They are drawn on top of each other and only the first one gets a marker.
- Hops without GeoIP data are placed between their neighbours and drawn hollow.
- **Latency sanity check:** light in fibre covers about 100 km per ms of round trip. A hop whose GeoIP location is further from home than `min RTT × 100 km + 1000 km` is marked as likely anycast (CDNs such as Cloudflare, Google, Fastly and Imperva list one head-office location for addresses served from many cities). It is placed between its neighbours, drawn hollow, and the detail screen says why. Home (when automatic) is where most hops under 40 ms agree, so one mislabelled router can't move it.
- Zoom (+/-), pan (arrows while zoomed in), F = fit route. The basemap is Natural Earth land (public domain). It's precompiled into a compact polyline asset, 110m for world views and 50m when zoomed in.

## 3. Controls

From the Cardputer Zero keyboard guide (`docs/05-keyboard.md`): there are no arrow keys. Fn + F / X / Z / C give Up / Down / Left / Right, Fn + K / N Home / End, Fn + L / M PageUp / PageDown, Fn + H help and Fn + J screenshot. Outside text fields the bare F / X / Z / C keys also act as arrows, so map and list navigation needs no Fn. That is why "fit route" moved from F to G.

| Key | Action |
|---|---|
| Enter | Start trace (new trace screen) / open hop detail / edit a setting |
| ↑ ↓ | Select hop (map and list) or setting. On the new-trace screen ↓ moves to the recent list |
| ← → | Change setting value / pan the map |
| Tab | Switch Map ↔ List. On the new-trace screen: cycle the interface |
| T | New trace target |
| R | Re-trace |
| Space | Stop / re-trace |
| + / - (or Fn+L / Fn+M), G | Zoom in/out, fit route |
| V | Run VirusTotal check on the selected hop now |
| E | Export trace (JSON + CSV) |
| S | Settings |
| Fn+H / Fn+J | Key help / screenshot |
| Esc | Back. Holding it (700 ms) exits, as other Cardputer Zero apps do |

## 4. Settings

**Trace**
- interface (lists every interface that's up, with its IPv4/IPv6)
- protocol ICMP / UDP / TCP
- destination port (UDP 33434+, TCP 443)
- max hops (30)
- probes per hop (3)
- timeout (1000 ms)
- probe interval
- packet size
- first TTL
- IP version auto/4/6
- reverse DNS on/off
- continuous (mtr-style) mode and refresh interval

**Network**
- DNS resolver (system / custom)
- HTTP proxy for API and database downloads
- offline mode (no external lookups at all)

**Threat intel**
- VirusTotal on/off
- API key (typed in, or read from `~/.config/tracerzero/vt_key`)
- check IPs / domains / both
- skip private ranges
- malicious threshold
- rate limit (default 4 req/min, 500/day, the free tier)
- cache TTL (24 h)
- "check destination only" quick mode

**GeoIP data**
- location mode: **auto** (default: offline database if installed, otherwise online), online, offline
- online lookups: ip-api.com batch API (free, no key), cached 30 days
- offline source: DB-IP Lite (free, no account, CC BY 4.0) or MaxMind GeoLite2 (needs your licence key)
- City / ASN / Country databases: download, update, delete
- auto-update monthly
- storage location

**Map & colours**
- latency thresholds
- colour by absolute RTT or by delta from the previous hop
- palette (default / colour-blind safe)
- home location (auto / manual lat-lon)
- city labels on/off
- basemap detail

**Display**
- theme (dark / high contrast)
- hostnames vs IPs in the list
- units

**About**
- version
- data attributions (DB-IP, Natural Earth, VirusTotal)
- licences

Config is stored at `~/.config/tracerzero/config.json` (mode 0600 because it holds the API key). History and cache go in `~/.local/share/tracerzero/tracerzero.db` (SQLite).

## 5. Probe engine (no root)

Verified on the device: `net.ipv4.ping_group_range = 0 2147483647`, so unprivileged ICMP sockets are available.

| Mode | How | Notes |
|---|---|---|
| ICMP (default) | `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)` + `IP_TTL` + `IP_RECVERR` | Echo requests, the same as Windows tracert. The kernel delivers the ICMP Time Exceeded reply from each hop on the error queue (`MSG_ERRQUEUE`). Best at reaching the destination |
| UDP | `SOCK_DGRAM` UDP + `IP_TTL` + `IP_RECVERR` | Classic Unix traceroute and `tracepath`. Port goes up per probe |
| TCP | non-blocking `connect()` with `IP_TTL` + `IP_RECVERR` | Gets through firewalls that block UDP and ICMP (e.g. :443). One probe at a time, so slower |
| IPv6 | the same with `IPV6_UNICAST_HOPS` + `IPV6_RECVERR` | |

- **Interface selection:** `bind()` to the chosen interface's source address. That needs no special rights. If the kernel allows it, also `SO_BINDTODEVICE` (allowed without root since Linux 5.7).
- **Timing:** kernel `SO_TIMESTAMPING` / `SO_TIMESTAMP` when available, otherwise `CLOCK_MONOTONIC`. Accuracy is under 1 ms.
- Runs on its own thread with `epoll`. A few TTLs are probed in parallel (ICMP/UDP), and results go to the UI through a lock-free queue.
- **Not supported:** TCP-SYN (needs `CAP_NET_RAW`). It could come later as a sideload-only build.

## 6. Enrichment pipeline

Each hop that replies goes through these async workers. The UI updates as each result comes in.

1. **Reverse DNS:** `getnameinfo` on a small thread pool, with a timeout of 2 s.
2. **GeoIP / ASN (online first):** by default the hops of a trace go to ip-api.com in **one batch request** (up to 100 IPs, 15 requests/min on the free tier). Results are cached in SQLite for 30 days, so the app works out of the box with 0 MB of data. The optional offline databases (`libmaxminddb`, memory-mapped `.mmdb`) are used first when installed. The City DB is about 130 MB on the SD card. "Offline" mode never sends hop IPs anywhere.
3. **VirusTotal v3:**
   - `GET /api/v3/ip_addresses/{ip}` and `/domains/{domain}`, with the `x-apikey` header.
   - A token-bucket limiter is set to the free tier. Lookups are queued in this order: destination first, then hops nearest the destination.
   - Results are cached in SQLite with their TTL. Errors (429, 401) are shown in the status line and never block the trace.
   - Reads `last_analysis_stats` (malicious / suspicious / harmless / undetected) and `last_analysis_date`.

### GeoIP download
- DB-IP Lite: `https://download.db-ip.com/free/dbip-{city|asn|country}-lite-YYYY-MM.mmdb.gz`. Try the current month, then fall back to the previous one.
- MaxMind: the GeoLite2 permalink using the user's account ID and licence key.
- Downloads go to a temporary file, then the app checks it, gunzips it, does a test open with libmaxminddb, and atomically renames it into place. Shows progress, can be cancelled, and resumes where possible.

## 7. Architecture

```
src/
  main.cpp            app entry, LVGL init, event loop
  core/probe/         ProbeEngine (icmp, udp, tcp, v4/v6), TraceSession
  core/enrich/        Resolver, GeoDb, VirusTotal, RateLimiter
  core/store/         Config (json), Cache + History (sqlite)
  core/net/           interface enumeration (getifaddrs), downloader (libcurl)
  ui/                 screens: new_trace, map, list, detail, settings, geoip, graph
  ui/widgets/         map canvas, hop table, chips, footer hints
assets/
  basemap_110m.bin, basemap_50m.bin   (generated by tools/basemap)
  fonts/, icons/
tools/
  mockups/render.py   regenerates docs/mockups
  basemap/            Natural Earth -> compact polyline asset
tests/                engine tests run on desktop against a fake network
```

The `core/` code has no LVGL dependency, so it builds and runs its tests on a PC. A small `tracerzero-cli` target prints traces as text, which helps with debugging over SSH.

## 8. Store listing

- `package_name`: `tracerzero`. `app_name`: TracerZero
- categories: **Security**, **System Tools**
- permissions: `network: true`. Everything else false (no background service)
- 1 to 6 screenshots at 320x170, taken on the device or in the simulator
- 256 px square icon
- licence: MIT. `source_repo`: https://github.com/T0-M/TracerZero
- first submission: a video of the app running on the device, posted on the PR

## 9. Milestones

1. **Spec + mockups** (this document)
2. **Core engine:** ICMP/UDP/TCP probes, interface selection, rDNS, GeoIP, VirusTotal, cache, config, CLI target, tests
3. **UI:** new trace, map, list, detail, settings, GeoIP manager on LVGL. Desktop simulator, then the device
4. **Ship:** `.deb` packaging, `app-builder.json`, icon and screenshots, on-device testing, Store submission
5. *(v1.1)* graph view, trace history browser, compare two traces, whois

## 10. Open questions

- Does the system status bar overlay full-screen apps? (Affects the 16 px header.)
- The keyboard guide's arrow and Fn conventions on the Cardputer Zero.
