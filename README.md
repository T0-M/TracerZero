# TracerZero

A modern visual traceroute for the M5Stack **Cardputer Zero** (320x170, Raspberry Pi CM0).

- World map with the route drawn hop by hop, with lines coloured by latency
- List and detail views with rDNS, GeoIP city/country and ASN
- Optional VirusTotal threat intel (bring your own API key). Flagged hops get a red ring
- GeoIP database download (DB-IP Lite or MaxMind GeoLite2) from inside the app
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
tracerzero-cli --geoip-download city             # DB-IP Lite city database (~130 MB)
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

## Data and files

| What | Where |
|---|---|
| Settings (incl. API key, mode 0600) | `~/.config/tracerzero/config.json` |
| VirusTotal key file (alternative) | `~/.config/tracerzero/vt_key` |
| GeoIP databases | `~/.local/share/tracerzero/geoip/{city,asn,country}.mmdb` |
| VirusTotal cache, recent targets | `~/.local/share/tracerzero/tracerzero.db` |

## Credits

- IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0), or MaxMind GeoLite2 with your own licence key
- Basemap: [Natural Earth](https://www.naturalearthdata.com) (public domain)
- Threat intelligence: [VirusTotal](https://www.virustotal.com) API v3 (your own key)
