#pragma once
#include <array>
#include <string>

#include <nlohmann/json_fwd.hpp>

#include "enrich/geoip_updater.hpp"
#include "probe/trace_session.hpp"
#include "util/latency.hpp"

namespace tz {

struct TraceConfig {
    std::string interface;          // empty = automatic
    Protocol proto = Protocol::Icmp;
    uint16_t udp_port = 33434;
    uint16_t tcp_port = 443;
    int max_hops = 30;
    int probes = 3;
    int timeout_ms = 1000;
    int interval_ms = 20;
    int first_ttl = 1;
    int payload = 24;
    int ip_version = 0;             // 0 auto (prefer v4), 4, 6
    bool reverse_dns = true;
    bool continuous = false;
    int cycle_interval_ms = 1000;
};

struct NetworkConfig {
    std::string proxy;              // for VirusTotal and downloads
    bool offline = false;           // no external lookups at all
};

struct IntelConfig {
    bool enabled = false;
    std::string api_key;            // stored in config.json (0600)
    bool check_ips = true;
    bool check_domains = true;      // the target's domain name
    bool check_hop_hostnames = false;  // rDNS names of every hop (uses more quota)
    bool skip_private = true;
    int threshold = 1;              // malicious engines for a red ring
    int per_minute = 4;
    int per_day = 500;
    int cache_ttl_h = 24;
    bool destination_only = false;
};

enum class GeoMode { Auto, Online, Offline };
const char* to_string(GeoMode m);
bool parse_geo_mode(const std::string& s, GeoMode& out);

struct GeoConfig {
    GeoMode mode = GeoMode::Auto;   // offline DB if installed, else online lookups
    GeoSource source = GeoSource::DbIp;
    std::string maxmind_account;
    std::string maxmind_key;
    bool auto_update = true;
    std::string dir;                // empty = data_dir()/geoip
};

struct MapConfig {
    LatencyThresholds thresholds;
    bool delta_mode = false;
    int palette = 0;                // 0 default, 1 colour-blind safe
    bool home_auto = true;
    double home_lat = 0, home_lon = 0;
    bool labels = true;
};

struct DisplayConfig {
    int theme = 0;                  // 0 dark, 1 high contrast
    bool show_hostnames = true;
};

struct Config {
    TraceConfig trace;
    NetworkConfig net;
    IntelConfig intel;
    GeoConfig geo;
    MapConfig map;
    DisplayConfig display;

    std::string geo_dir() const;
    TraceOptions trace_options(const std::string& target) const;

    static std::string default_path();
    // Missing or unreadable files give defaults; bad values are clamped.
    static Config load(const std::string& path, std::string* err = nullptr);
    bool save(const std::string& path, std::string* err = nullptr) const;  // writes 0600

    // API key precedence: TZ_VT_KEY env > config > ~/.config/tracerzero/vt_key file.
    std::string effective_vt_key() const;
};

void to_json(nlohmann::json& j, const Config& c);
void from_json(const nlohmann::json& j, Config& c);

}  // namespace tz
