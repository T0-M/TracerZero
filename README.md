# TracerZero

A modern visual traceroute for the M5Stack **Cardputer Zero** (320x170, Raspberry Pi CM0).

- World map with the route drawn hop by hop, with lines coloured by latency
- List and detail views with rDNS, GeoIP city/country and ASN
- Optional VirusTotal threat intel (bring your own API key). Flagged hops get a red ring
- Hop locations with no setup: free online lookups (ip-api.com, cached on the device), or an optional offline GeoIP database (DB-IP Lite or MaxMind GeoLite2) for no-internet or private use
- Choose the network interface, protocol (ICMP / UDP / TCP) and more. **Runs without root**

Status: the core engine and the command-line tool work. The LVGL screens come next. See [docs/SPEC.md](docs/SPEC.md) and the [mockups](docs/mockups/).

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

## Credits

- Online IP geolocation by [ip-api.com](https://ip-api.com) (free, non-commercial)
- Offline IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), or MaxMind GeoLite2 with your own licence key
- Basemap: [Natural Earth](https://www.naturalearthdata.com) (public domain)
- Threat intelligence: [VirusTotal](https://www.virustotal.com) API v3 (your own key)
