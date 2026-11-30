# TracerZero

A modern visual traceroute for the M5Stack **Cardputer Zero** (320x170, Raspberry Pi CM0).

- World map with the route drawn hop by hop, with lines coloured by latency
- List and detail views with rDNS, GeoIP city/country and ASN
- Optional VirusTotal threat intel (bring your own API key). Flagged hops get a red ring
- Hop locations with no setup: free online lookups (ip-api.com, cached on the device), or an optional offline GeoIP database (DB-IP Lite or MaxMind GeoLite2) for no-internet or private use
- Choose the network interface, protocol (ICMP / UDP / TCP) and more. **Runs without root**

Status: the engine, the command-line tool and the app screens work (tested on a desktop and in CI; on-device testing is next). See [docs/SPEC.md](docs/SPEC.md).

| Map | List |
|---|---|
| ![Map](docs/screenshots/01-map.png) | ![List](docs/screenshots/02-list.png) |
| ![Hop detail](docs/screenshots/03-detail.png) | ![Settings](docs/screenshots/04-settings.png) |

*Rendered by the app itself from sample data (`tracerzero --demo --screenshot DIR`). Documentation IPs and fictional hosts.*

## Build

Debian/Ubuntu/Raspberry Pi OS:

```sh
sudo apt install cmake ninja-build g++ pkg-config python3 \
  libcurl4-openssl-dev libmaxminddb-dev libsqlite3-dev zlib1g-dev nlohmann-json3-dev
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build          # unit tests
sudo tests/integration/netns_test.sh build/src/cli/tracerzero-cli   # multi-hop test in network namespaces
```

## The app

`tracerzero` draws on the framebuffer (`/dev/fb0`) and reads the keyboard from `/dev/input` without grabbing it, like other Cardputer Zero apps. It does not need root.

```sh
build/src/app/tracerzero                      # on the device
build/src/app/tracerzero --trace example.com  # start tracing straight away
build/src/app/tracerzero --demo --screenshot shots   # render every screen to PNG (no display needed)
```

The Cardputer Zero has no arrow keys. **Fn + F / X / Z / C** are up / down / left / right, and outside text fields the bare **F / X / Z / C** keys work as arrows too.

| Key | Action |
|---|---|
| ↑ ↓ | Select hop (map, list, detail) or setting |
| ← → | Pan the map · change a setting |
| Enter | Start trace · hop details · edit a setting |
| Tab | Switch map / list (on the new-trace screen: choose interface) |
| + / - (Fn+L / Fn+M) | Zoom in / out |
| G | Fit the route |
| R · Space | Re-trace · stop |
| V | VirusTotal re-check of the selected hop |
| E | Export JSON + CSV to `~/.local/share/tracerzero/exports` |
| T · S | New trace · settings |
| Fn+H · Fn+J | Key help · screenshot (to `~/.local/share/tracerzero/screenshots`) |
| Esc · hold Esc | Back · exit |

## Package (.deb for the Store)

Build on Debian trixie arm64 (the Cardputer Zero's OS), natively or in a container, so the package depends on the right library versions. CI does this on every push and uploads `tracerzero_<version>-1_arm64.deb` as an artifact.

```sh
cmake -S . -B build-deb -G Ninja -DCMAKE_BUILD_TYPE=Release -DTZ_BUILD_CLI=OFF -DTZ_BUILD_TESTS=OFF
cmake --build build-deb && (cd build-deb && cpack)
python3 tools/check_store.py build-deb/dist/tracerzero_*_arm64.deb
```

It installs `/usr/bin/tracerzero` and a launcher entry with its icon under `/usr/share/APPLaunch`. The Store listing lives in [app-builder.json](app-builder.json). The command-line tool is left out of the package.

## Command-line tool

`tracerzero-cli` runs the same engine as the app. It's handy over SSH:

```sh
tracerzero-cli example.com                       # ICMP (default)
tracerzero-cli -P udp -i wlan0 example.com       # UDP from wlan0
tracerzero-cli -P tcp -p 443 example.com         # TCP connect, gets through most firewalls
tracerzero-cli -c 10 example.com                 # 10 cycles, mtr-style averages
tracerzero-cli --geo-mode offline example.com    # never send hop IPs to an online service
tracerzero-cli --geoip-download city             # optional offline DB-IP Lite city database (~130 MB)
tracerzero-cli --geoip-download asn
TZ_VT_KEY=... tracerzero-cli --vt example.com    # VirusTotal checks
tracerzero-cli --json --export ~/traces example.com
tracerzero-cli --list-interfaces
```

## How it traces without root

Each probe is an ordinary unprivileged socket with its own TTL. `IP_RECVERR` / `IPV6_RECVERR` makes the kernel hand the routers' ICMP *Time Exceeded* replies back on the socket's error queue:

| Mode | Socket | Destination reached when |
|---|---|---|
| ICMP | `SOCK_DGRAM` + `IPPROTO_ICMP` ("ping socket") | echo reply |
| UDP | connected `SOCK_DGRAM` | port unreachable from the target |
| TCP | non-blocking `connect()` | SYN-ACK or RST |

ICMP mode needs `net.ipv4.ping_group_range` to include the user. The Cardputer Zero ships with `0 2147483647`, which covers every user.

## Where locations come from

| Mode | Behaviour |
|---|---|
| `auto` (default) | Uses the offline database if one is installed and knows the IP. Otherwise one online batch request covers the whole trace |
| `online` | Always uses ip-api.com (free, no key, up to 100 IPs per request, 15 requests/min). Results are cached for 30 days |
| `offline` | Downloaded databases only. Nothing leaves the device |

Private and CGNAT hops are never looked up. The global *offline* switch in settings disables all online lookups (locations and VirusTotal). Note: ip-api's free tier is plain HTTP and for non-commercial use.

## Data and files

| What | Where |
|---|---|
| Settings (incl. API key, mode 0600) | `~/.config/tracerzero/config.json` |
| VirusTotal key file (alternative) | `~/.config/tracerzero/vt_key` |
| GeoIP databases | `~/.local/share/tracerzero/geoip/{city,asn,country}.mmdb` |
| VirusTotal + location cache, recent targets | `~/.local/share/tracerzero/tracerzero.db` |

## Licence

MIT, see [LICENSE](LICENSE). The bundled Inter font is under the SIL Open Font License 1.1.

## Credits

- Online IP geolocation by [ip-api.com](https://ip-api.com) (free, non-commercial)
- Offline IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), or MaxMind GeoLite2 with your own licence key
- Basemap: [Natural Earth](https://www.naturalearthdata.com) (public domain)
- Threat intelligence: [VirusTotal](https://www.virustotal.com) API v3 (your own key)
- UI: [LVGL](https://lvgl.io) (MIT), font [Inter](https://rsms.me/inter/) (SIL OFL 1.1)
