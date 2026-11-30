#include "store/config.hpp"

#include <algorithm>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

#include "store/fsutil.hpp"

namespace tz {

using nlohmann::json;

const char* to_string(GeoMode m) {
    switch (m) {
        case GeoMode::Online: return "online";
        case GeoMode::Offline: return "offline";
        default: return "auto";
    }
}

bool parse_geo_mode(const std::string& s, GeoMode& out) {
    if (s == "auto") out = GeoMode::Auto;
    else if (s == "online") out = GeoMode::Online;
    else if (s == "offline") out = GeoMode::Offline;
    else return false;
    return true;
}

std::string Config::default_path() { return config_dir() + "/config.json"; }

std::string Config::geo_dir() const { return geo.dir.empty() ? data_dir() + "/geoip" : expand_home(geo.dir); }

TraceOptions Config::trace_options(const std::string& target) const {
    TraceOptions o;
    o.target = target;
    o.proto = trace.proto;
    o.port = trace.proto == Protocol::Tcp ? trace.tcp_port : trace.udp_port;
    o.first_ttl = trace.first_ttl;
    o.max_hops = trace.max_hops;
    o.probes = trace.probes;
    o.timeout_ms = trace.timeout_ms;
    o.interval_ms = trace.interval_ms;
    o.parallel_ttls = trace.proto == Protocol::Tcp ? 2 : 6;
    o.family = trace.ip_version == 4 ? AF_INET : trace.ip_version == 6 ? AF_INET6 : AF_UNSPEC;
    o.interface = trace.interface;
    o.payload = size_t(trace.payload);
    o.continuous = trace.continuous;
    o.cycle_interval_ms = trace.cycle_interval_ms;
    return o;
}

std::string Config::effective_vt_key() const {
    if (const char* e = std::getenv("TZ_VT_KEY"); e && *e) return e;
    if (!intel.api_key.empty()) return intel.api_key;
    std::ifstream in(config_dir() + "/vt_key");
    std::string k;
    if (in) std::getline(in, k);
    k.erase(std::remove_if(k.begin(), k.end(), [](char c) { return isspace(static_cast<unsigned char>(c)); }), k.end());
    return k;
}

void to_json(json& j, const Config& c) {
    j = json{
        {"version", 1},
        {"trace",
         {{"interface", c.trace.interface},
          {"protocol", to_string(c.trace.proto)},
          {"udp_port", c.trace.udp_port},
          {"tcp_port", c.trace.tcp_port},
          {"max_hops", c.trace.max_hops},
          {"probes", c.trace.probes},
          {"timeout_ms", c.trace.timeout_ms},
          {"interval_ms", c.trace.interval_ms},
          {"first_ttl", c.trace.first_ttl},
          {"payload", c.trace.payload},
          {"ip_version", c.trace.ip_version},
          {"reverse_dns", c.trace.reverse_dns},
          {"continuous", c.trace.continuous},
          {"cycle_interval_ms", c.trace.cycle_interval_ms}}},
        {"network", {{"proxy", c.net.proxy}, {"offline", c.net.offline}}},
        {"intel",
         {{"enabled", c.intel.enabled},
          {"api_key", c.intel.api_key},
          {"check_ips", c.intel.check_ips},
          {"check_domains", c.intel.check_domains},
          {"check_hop_hostnames", c.intel.check_hop_hostnames},
          {"skip_private", c.intel.skip_private},
          {"threshold", c.intel.threshold},
          {"per_minute", c.intel.per_minute},
          {"per_day", c.intel.per_day},
          {"cache_ttl_h", c.intel.cache_ttl_h},
          {"destination_only", c.intel.destination_only}}},
        {"geoip",
         {{"mode", to_string(c.geo.mode)},
          {"source", to_string(c.geo.source)},
          {"maxmind_account", c.geo.maxmind_account},
          {"maxmind_key", c.geo.maxmind_key},
          {"auto_update", c.geo.auto_update},
          {"dir", c.geo.dir}}},
        {"map",
         {{"thresholds_ms", c.map.thresholds.ms},
          {"delta_mode", c.map.delta_mode},
          {"palette", c.map.palette},
          {"home_auto", c.map.home_auto},
          {"home_lat", c.map.home_lat},
          {"home_lon", c.map.home_lon},
          {"labels", c.map.labels}}},
        {"display", {{"theme", c.display.theme}, {"show_hostnames", c.display.show_hostnames}}},
    };
}

void from_json(const json& j, Config& c) {
    Config d;  // defaults
    if (auto t = j.find("trace"); t != j.end() && t->is_object()) {
        c.trace.interface = t->value("interface", d.trace.interface);
        c.trace.proto = parse_protocol(t->value("protocol", "icmp")).value_or(d.trace.proto);
        c.trace.udp_port = t->value("udp_port", d.trace.udp_port);
        c.trace.tcp_port = t->value("tcp_port", d.trace.tcp_port);
        c.trace.max_hops = std::clamp(t->value("max_hops", d.trace.max_hops), 1, 64);
        c.trace.probes = std::clamp(t->value("probes", d.trace.probes), 1, 10);
        c.trace.timeout_ms = std::clamp(t->value("timeout_ms", d.trace.timeout_ms), 100, 10000);
        c.trace.interval_ms = std::clamp(t->value("interval_ms", d.trace.interval_ms), 0, 2000);
        c.trace.first_ttl = std::clamp(t->value("first_ttl", d.trace.first_ttl), 1, 64);
        c.trace.payload = std::clamp(t->value("payload", d.trace.payload), 0, 1400);
        int v = t->value("ip_version", 0);
        c.trace.ip_version = (v == 4 || v == 6) ? v : 0;
        c.trace.reverse_dns = t->value("reverse_dns", d.trace.reverse_dns);
        c.trace.continuous = t->value("continuous", d.trace.continuous);
        c.trace.cycle_interval_ms = std::clamp(t->value("cycle_interval_ms", d.trace.cycle_interval_ms), 200, 60000);
    }
    if (auto n = j.find("network"); n != j.end() && n->is_object()) {
        c.net.proxy = n->value("proxy", "");
        c.net.offline = n->value("offline", false);
    }
    if (auto i = j.find("intel"); i != j.end() && i->is_object()) {
        c.intel.enabled = i->value("enabled", d.intel.enabled);
        c.intel.api_key = i->value("api_key", "");
        c.intel.check_ips = i->value("check_ips", d.intel.check_ips);
        c.intel.check_domains = i->value("check_domains", d.intel.check_domains);
        c.intel.check_hop_hostnames = i->value("check_hop_hostnames", d.intel.check_hop_hostnames);
        c.intel.skip_private = i->value("skip_private", d.intel.skip_private);
        c.intel.threshold = std::clamp(i->value("threshold", d.intel.threshold), 1, 100);
        c.intel.per_minute = std::clamp(i->value("per_minute", d.intel.per_minute), 1, 1000);
        c.intel.per_day = std::clamp(i->value("per_day", d.intel.per_day), 1, 1000000);
        c.intel.cache_ttl_h = std::clamp(i->value("cache_ttl_h", d.intel.cache_ttl_h), 0, 24 * 90);
        c.intel.destination_only = i->value("destination_only", d.intel.destination_only);
    }
    if (auto g = j.find("geoip"); g != j.end() && g->is_object()) {
        GeoMode gm = d.geo.mode;
        parse_geo_mode(g->value("mode", "auto"), gm);
        c.geo.mode = gm;
        GeoSource s = d.geo.source;
        parse_geo_source(g->value("source", "dbip"), s);
        c.geo.source = s;
        c.geo.maxmind_account = g->value("maxmind_account", "");
        c.geo.maxmind_key = g->value("maxmind_key", "");
        c.geo.auto_update = g->value("auto_update", d.geo.auto_update);
        c.geo.dir = g->value("dir", "");
    }
    if (auto m = j.find("map"); m != j.end() && m->is_object()) {
        if (auto th = m->find("thresholds_ms"); th != m->end() && th->is_array() && th->size() == 3) {
            for (int k = 0; k < 3; ++k) c.map.thresholds.ms[k] = std::clamp((*th)[k].get<double>(), 1.0, 5000.0);
            std::sort(c.map.thresholds.ms.begin(), c.map.thresholds.ms.end());
        }
        c.map.delta_mode = m->value("delta_mode", false);
        c.map.palette = std::clamp(m->value("palette", 0), 0, 1);
        c.map.home_auto = m->value("home_auto", true);
        c.map.home_lat = std::clamp(m->value("home_lat", 0.0), -90.0, 90.0);
        c.map.home_lon = std::clamp(m->value("home_lon", 0.0), -180.0, 180.0);
        c.map.labels = m->value("labels", true);
    }
    if (auto ds = j.find("display"); ds != j.end() && ds->is_object()) {
        c.display.theme = std::clamp(ds->value("theme", 0), 0, 1);
        c.display.show_hostnames = ds->value("show_hostnames", true);
    }
}

Config Config::load(const std::string& path, std::string* err) {
    Config c;
    std::ifstream in(path);
    if (!in) return c;
    try {
        json j = json::parse(in);
        from_json(j, c);
    } catch (const std::exception& e) {
        if (err) *err = std::string("config ignored: ") + e.what();
        return Config{};
    }
    return c;
}

bool Config::save(const std::string& path, std::string* err) const {
    auto slash = path.rfind('/');
    if (slash != std::string::npos && !make_dirs(path.substr(0, slash))) {
        if (err) *err = "cannot create config directory";
        return false;
    }
    json j = *this;
    if (!write_file_atomic(path, j.dump(2) + "\n", 0600)) {
        if (err) *err = "cannot write " + path;
        return false;
    }
    return true;
}

}  // namespace tz
