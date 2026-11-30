// tracerzero-cli: text front end for the TracerZero engine. Useful over SSH
// for debugging, and as an end-to-end test of the core library.
#include <getopt.h>
#include <signal.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <iostream>
#include <map>
#include <nlohmann/json.hpp>
#include <thread>

#include "enrich/geo_service.hpp"
#include "enrich/geoip_updater.hpp"
#include "intel/intel_service.hpp"
#include "net/http.hpp"
#include "net/interfaces.hpp"
#include "store/cache.hpp"
#include "store/config.hpp"
#include "store/export.hpp"
#include "store/fsutil.hpp"
#include "trace_model.hpp"
#include "util/latency.hpp"

using namespace tz;

namespace {
volatile sig_atomic_t g_interrupted = 0;
void on_sigint(int) { g_interrupted = 1; }

bool g_color = false;
std::string rgb(uint32_t c) {
    if (!g_color) return {};
    char b[32];
    std::snprintf(b, sizeof b, "\x1b[38;2;%u;%u;%um", (c >> 16) & 255, (c >> 8) & 255, c & 255);
    return b;
}
const char* reset() { return g_color ? "\x1b[0m" : ""; }
const char* red() { return g_color ? "\x1b[1;31m" : ""; }
const char* dim() { return g_color ? "\x1b[2m" : ""; }

void usage() {
    std::puts(
        "Usage: tracerzero-cli [options] <target>\n"
        "\n"
        "Trace options:\n"
        "  -P, --protocol P     icmp (default), udp or tcp\n"
        "  -p, --port N         destination port (udp 33434, tcp 443)\n"
        "  -i, --interface IF   send from this interface (e.g. wlan0)\n"
        "  -m, --max-hops N     maximum TTL (30)\n"
        "  -q, --probes N       probes per hop (3)\n"
        "  -w, --timeout MS     per-probe timeout (1000)\n"
        "  -f, --first-ttl N    start at this TTL (1)\n"
        "  -4 / -6              force IPv4 / IPv6\n"
        "  -n                   no reverse DNS\n"
        "  -c, --cycles N       repeat N times, mtr-style (0 = until Ctrl-C)\n"
        "\n"
        "Enrichment and output:\n"
        "      --vt             enable VirusTotal (key: TZ_VT_KEY, config, or vt_key file)\n"
        "      --vt-wait S      wait up to S seconds for VirusTotal results (60)\n"
        "      --geo-mode M     auto (default), online or offline\n"
        "      --geoip-dir DIR  GeoIP databases (city.mmdb, asn.mmdb)\n"
        "      --json           print the result as JSON\n"
        "      --export DIR     write JSON + CSV to DIR\n"
        "      --config PATH    config file (default ~/.config/tracerzero/config.json)\n"
        "\n"
        "Other commands:\n"
        "      --list-interfaces\n"
        "      --geoip-status\n"
        "      --geoip-download KIND   city, asn or country\n"
        "      --source S              dbip (default) or maxmind\n"
        "      --version\n");
}

std::string fmt_ms(double v) {
    if (v < 0) return "*";
    char b[32];
    std::snprintf(b, sizeof b, v < 10 ? "%.2f" : v < 100 ? "%.1f" : "%.0f", v);
    return b;
}

std::string vt_badge(const HopView& h) {
    const VtVerdict* v = nullptr;
    if (h.vt_domain && h.vt_domain->flagged()) v = &*h.vt_domain;
    else if (h.vt_ip) v = &*h.vt_ip;
    else if (h.vt_domain) v = &*h.vt_domain;
    if (!v) return "";
    char b[96];
    switch (v->status) {
        case VtVerdict::Malicious:
            std::snprintf(b, sizeof b, "%s(!) VT %d/%d malicious%s", red(), v->malicious, v->engines(), reset());
            return b;
        case VtVerdict::Suspicious:
            std::snprintf(b, sizeof b, "VT %d mal / %d susp", v->malicious, v->suspicious);
            return b;
        case VtVerdict::Clean: return "VT clean";
        case VtVerdict::NotFound: return "VT unknown";
        case VtVerdict::Error: return "VT error";
        default: return "";
    }
}

void print_hop(const HopView& h, const Config& cfg) {
    const auto& st = h.hop.stats;
    uint32_t col = bucket_rgb(bucket_for(st.avg(), cfg.map.thresholds), cfg.map.palette);
    std::printf("%3d  ", h.hop.ttl);
    if (!h.addr.valid()) {
        std::printf("%s* * *%s\n", dim(), reset());
        return;
    }
    std::string name = h.hostname.empty() ? h.addr.str() : h.hostname + " (" + h.addr.str() + ")";
    std::printf("%-52s %s%7s ms%s  %5.1f%%", name.c_str(), rgb(col).c_str(), fmt_ms(st.avg()).c_str(), reset(),
                st.loss_pct());
    if (!h.geo.country_iso.empty())
        std::printf("  %s%s", h.geo.country_iso.c_str(), h.geo.city.empty() ? "" : (" " + h.geo.city).c_str());
    if (h.geo_suspect) std::printf(" (anycast?)");
    if (h.geo.asn) std::printf("  AS%u", h.geo.asn);
    if (h.cls != IpClass::Public) std::printf("  %s[%s]%s", dim(), to_string(h.cls), reset());
    if (!h.hop.flag.empty()) std::printf("  %s", h.hop.flag.c_str());
    std::string vt = vt_badge(h);
    if (!vt.empty()) std::printf("  %s", vt.c_str());
    std::printf("\n");
}

int cmd_list_interfaces() {
    for (const auto& i : list_interfaces()) {
        std::printf("%-12s %s%s\n", i.name.c_str(), i.up ? "up  " : "down", i.loopback ? "  loopback" : "");
        for (const auto& a : i.v4) std::printf("    %s\n", a.str().c_str());
        for (const auto& a : i.v6) std::printf("    %s\n", a.str().c_str());
    }
    return 0;
}

int cmd_geoip_status(const Config& cfg) {
    std::string dir = cfg.geo_dir();
    std::printf("Location mode: %s%s\n", to_string(cfg.geo.mode),
                cfg.geo.mode == GeoMode::Offline ? "" : "  (online lookups via ip-api.com when needed)");
    std::printf("GeoIP directory: %s\n", dir.c_str());
    for (GeoKind k : {GeoKind::City, GeoKind::Asn, GeoKind::Country}) {
        auto st = geoip_status(dir, k);
        if (!st.installed) std::printf("  %-8s not installed\n", to_string(k));
        else
            std::printf("  %-8s %s %s  %.1f MB\n", to_string(k), st.source.c_str(), st.version.c_str(),
                        double(st.size) / 1e6);
    }
    return 0;
}

int cmd_geoip_download(const Config& cfg, const std::string& kind_s, const std::string& source_s) {
    GeoUpdateOptions o;
    if (!parse_geo_kind(kind_s, o.kind)) {
        std::fprintf(stderr, "unknown database kind: %s\n", kind_s.c_str());
        return 2;
    }
    o.source = cfg.geo.source;
    if (!source_s.empty() && !parse_geo_source(source_s, o.source)) {
        std::fprintf(stderr, "unknown source: %s\n", source_s.c_str());
        return 2;
    }
    o.dir = cfg.geo_dir();
    o.maxmind_account = cfg.geo.maxmind_account;
    o.maxmind_key = cfg.geo.maxmind_key;
    o.proxy = cfg.net.proxy;
    CurlHttpClient http;
    std::atomic<bool> cancel{false};
    std::string err;
    int last_pct = -1;
    bool ok = update_geoip(http, o, [&](uint64_t now, uint64_t total) {
        int pct = total ? int(now * 100 / total) : -1;
        if (pct != last_pct && isatty(2)) {
            std::fprintf(stderr, "\rdownloading %s: %3d%%  %.1f MB", to_string(o.kind), pct < 0 ? 0 : pct,
                         double(now) / 1e6);
            last_pct = pct;
        }
    }, &cancel, &err);
    if (isatty(2)) std::fprintf(stderr, "\n");
    if (!ok) {
        std::fprintf(stderr, "GeoIP download failed: %s\n", err.c_str());
        return 1;
    }
    return cmd_geoip_status(cfg);
}
}  // namespace

int main(int argc, char** argv) {
    enum {
        OPT_VT = 1000, OPT_VT_WAIT, OPT_GEO_DIR, OPT_JSON, OPT_EXPORT, OPT_CONFIG, OPT_LIST_IF,
        OPT_GEO_STATUS, OPT_GEO_DL, OPT_SOURCE, OPT_VERSION, OPT_GEO_MODE
    };
    static option longopts[] = {
        {"protocol", required_argument, nullptr, 'P'}, {"port", required_argument, nullptr, 'p'},
        {"interface", required_argument, nullptr, 'i'}, {"max-hops", required_argument, nullptr, 'm'},
        {"probes", required_argument, nullptr, 'q'}, {"timeout", required_argument, nullptr, 'w'},
        {"first-ttl", required_argument, nullptr, 'f'}, {"cycles", required_argument, nullptr, 'c'},
        {"vt", no_argument, nullptr, OPT_VT}, {"vt-wait", required_argument, nullptr, OPT_VT_WAIT},
        {"geoip-dir", required_argument, nullptr, OPT_GEO_DIR},
        {"geo-mode", required_argument, nullptr, OPT_GEO_MODE}, {"json", no_argument, nullptr, OPT_JSON},
        {"export", required_argument, nullptr, OPT_EXPORT}, {"config", required_argument, nullptr, OPT_CONFIG},
        {"list-interfaces", no_argument, nullptr, OPT_LIST_IF},
        {"geoip-status", no_argument, nullptr, OPT_GEO_STATUS},
        {"geoip-download", required_argument, nullptr, OPT_GEO_DL},
        {"source", required_argument, nullptr, OPT_SOURCE}, {"version", no_argument, nullptr, OPT_VERSION},
        {"help", no_argument, nullptr, 'h'}, {nullptr, 0, nullptr, 0}};

    std::string config_path = Config::default_path();
    // First pass: find --config so later flags override the file.
    for (int i = 1; i < argc - 1; ++i)
        if (std::strcmp(argv[i], "--config") == 0) config_path = argv[i + 1];
    std::string cfg_err;
    Config cfg = Config::load(config_path, &cfg_err);
    if (!cfg_err.empty()) std::fprintf(stderr, "warning: %s\n", cfg_err.c_str());

    bool json_out = false, vt = false, list_if = false, geo_status = false;
    int vt_wait = 60, cycles = 1;
    std::string export_dir, geo_dl, source;
    int c;
    while ((c = getopt_long(argc, argv, "P:p:i:m:q:w:f:c:46nh", longopts, nullptr)) != -1) {
        switch (c) {
            case 'P':
                if (auto p = parse_protocol(optarg)) cfg.trace.proto = *p;
                else {
                    std::fprintf(stderr, "unknown protocol: %s\n", optarg);
                    return 2;
                }
                break;
            case 'p': cfg.trace.udp_port = cfg.trace.tcp_port = uint16_t(std::atoi(optarg)); break;
            case 'i': cfg.trace.interface = optarg; break;
            case 'm': cfg.trace.max_hops = std::atoi(optarg); break;
            case 'q': cfg.trace.probes = std::atoi(optarg); break;
            case 'w': cfg.trace.timeout_ms = std::atoi(optarg); break;
            case 'f': cfg.trace.first_ttl = std::atoi(optarg); break;
            case 'c': cycles = std::atoi(optarg); break;
            case '4': cfg.trace.ip_version = 4; break;
            case '6': cfg.trace.ip_version = 6; break;
            case 'n': cfg.trace.reverse_dns = false; break;
            case OPT_VT: vt = true; break;
            case OPT_VT_WAIT: vt_wait = std::atoi(optarg); break;
            case OPT_GEO_DIR: cfg.geo.dir = optarg; break;
            case OPT_GEO_MODE:
                if (!parse_geo_mode(optarg, cfg.geo.mode)) {
                    std::fprintf(stderr, "unknown geo mode: %s\n", optarg);
                    return 2;
                }
                break;
            case OPT_JSON: json_out = true; break;
            case OPT_EXPORT: export_dir = optarg; break;
            case OPT_CONFIG: break;
            case OPT_LIST_IF: list_if = true; break;
            case OPT_GEO_STATUS: geo_status = true; break;
            case OPT_GEO_DL: geo_dl = optarg; break;
            case OPT_SOURCE: source = optarg; break;
            case OPT_VERSION: std::printf("tracerzero-cli %s\n", TZ_VERSION); return 0;
            case 'h': usage(); return 0;
            default: usage(); return 2;
        }
    }
    if (list_if) return cmd_list_interfaces();
    if (geo_status) return cmd_geoip_status(cfg);
    if (!geo_dl.empty()) return cmd_geoip_download(cfg, geo_dl, source);
    if (optind >= argc) {
        usage();
        return 2;
    }
    std::string target = argv[optind];
    g_color = isatty(1) && !json_out && !std::getenv("NO_COLOR");
    if (cycles != 1) {
        cfg.trace.continuous = true;
    }
    if (vt) cfg.intel.enabled = true;

    Cache cache;
    make_dirs(data_dir());
    cache.open(data_dir() + "/tracerzero.db");
    CurlHttpClient http;
    GeoService geo(http, &cache, cfg);
    std::unique_ptr<IntelService> intel;
    if (cfg.intel.enabled) {
        if (cfg.effective_vt_key().empty()) {
            std::fprintf(stderr, "VirusTotal enabled but no API key (set TZ_VT_KEY)\n");
            return 2;
        }
        intel = std::make_unique<IntelService>(http, &cache, cfg);
    }

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    TraceModel model(cfg, &geo, intel.get());
    std::time_t started = std::time(nullptr);
    model.start(target);

    if (!json_out) {
        std::printf("tracerzero to %s, %s, max %d hops%s%s\n", target.c_str(), to_string(cfg.trace.proto),
                    cfg.trace.max_hops, cfg.trace.interface.empty() ? "" : ", via ",
                    cfg.trace.interface.c_str());
        auto gs = geo.status();
        if (!gs.offline_db && !gs.online_allowed)
            std::printf("%s(no locations: offline mode and no GeoIP database; run --geoip-download city)%s\n",
                        dim(), reset());
    }

    // Print each hop as soon as its probes are in (first cycle only).
    size_t printed = 0;
    int printed_cycle = 0;
    while (model.running()) {
        if (g_interrupted) model.stop();
        if (cycles > 0 && model.cycles() >= cycles) model.stop();
        if (!json_out && printed_cycle == 0) {
            auto hops = model.hops();
            while (printed < hops.size() && hops[printed].hop.stats.sent() >= unsigned(cfg.trace.probes)) {
                bool next_done = printed + 1 < hops.size();
                if (!next_done && model.cycles() == 0) break;
                print_hop(hops[printed++], cfg);
            }
            if (model.cycles() > 0) printed_cycle = 1;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    model.wait();
    if (!model.error().empty()) {
        std::fprintf(stderr, "error: %s\n", model.error().c_str());
        return 1;
    }

    // Wait for outstanding online location lookups (usually one request).
    geo.wait_idle(15000);
    if (!geo.status().last_error.empty() && !json_out)
        std::fprintf(stderr, "locations: %s\n", geo.status().last_error.c_str());

    // Wait for outstanding VirusTotal lookups.
    if (intel) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(vt_wait);
        while (!g_interrupted && std::chrono::steady_clock::now() < deadline) {
            auto st = intel->status();
            if (st.queued == 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                if (intel->status().queued == 0) break;
            }
            if (!json_out && isatty(2))
                std::fprintf(stderr, "\rVirusTotal: %d lookups queued (%d/%d used today) ", st.queued,
                             st.used_today, st.per_day);
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
        if (!json_out && isatty(2)) std::fprintf(stderr, "\r%60s\r", "");
        if (!intel->status().last_error.empty())
            std::fprintf(stderr, "VirusTotal: %s\n", intel->status().last_error.c_str());
    }

    auto hops = model.hops();
    TraceRecord rec{target, model.destination(), to_string(cfg.trace.proto), cfg.trace.interface,
                    int64_t(started), hops};

    if (json_out) {
        std::cout << trace_to_json(rec).dump(2) << "\n";
    } else {
        bool any_public = false;
        for (const auto& h : hops) any_public |= h.addr.valid() && h.cls == IpClass::Public;
        // Online locations usually arrive after the live lines were printed.
        bool late_geo = any_public && geo.status().online_allowed;
        if (cycles != 1 || intel || late_geo) {
            // Reprint the final table (averages over all cycles, VT results).
            if (printed > 0) std::printf("\n");
            for (const auto& h : hops) print_hop(h, cfg);
        } else {
            for (size_t i = printed; i < hops.size(); ++i) print_hop(hops[i], cfg);
        }
        int flagged = 0;
        for (const auto& h : hops) flagged += h.flagged();
        if (flagged) std::printf("%s%d hop(s) flagged by VirusTotal%s\n", red(), flagged, reset());
    }

    if (!export_dir.empty()) {
        std::string err;
        std::string base = export_trace(rec, expand_home(export_dir), &err);
        if (base.empty()) std::fprintf(stderr, "export failed: %s\n", err.c_str());
        else if (!json_out) std::printf("saved %s.json and .csv\n", base.c_str());
    }
    if (!hops.empty()) {
        double last = hops.back().hop.stats.avg();
        cache.add_recent({target, int(hops.size()), last, int64_t(started)});
    }
    return 0;
}
