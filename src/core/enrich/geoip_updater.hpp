#pragma once
#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include "net/http.hpp"

namespace tz {

enum class GeoSource { DbIp, MaxMind };
enum class GeoKind { City, Asn, Country };

const char* to_string(GeoSource s);
const char* to_string(GeoKind k);
bool parse_geo_kind(const std::string& s, GeoKind& out);
bool parse_geo_source(const std::string& s, GeoSource& out);

struct GeoUpdateOptions {
    GeoSource source = GeoSource::DbIp;
    GeoKind kind = GeoKind::City;
    std::string dir;                 // e.g. ~/.local/share/tracerzero/geoip
    std::string maxmind_account;     // MaxMind only
    std::string maxmind_key;         // MaxMind only
    std::string proxy;
};

struct GeoDbStatus {
    bool installed = false;
    std::string path;
    std::string source;              // "dbip" / "maxmind"
    std::string version;             // "2026-11" for DB-IP, build date for MaxMind
    uint64_t size = 0;
    int64_t installed_at = 0;        // unix time
};

// DB-IP Lite publishes monthly files named by YYYY-MM. Returns the current
// month's URL first, then the previous month's as a fallback (new files
// appear on the 1st and may lag a little).
std::vector<std::string> dbip_urls(GeoKind kind, int year, int month);
std::string maxmind_url(GeoKind kind);
std::string geo_filename(GeoKind kind);  // "city.mmdb" etc.

// Download, decompress, verify (test-open with libmaxminddb) and atomically
// install one database into opts.dir. Safe to cancel at any point.
bool update_geoip(HttpClient& http, const GeoUpdateOptions& opts, ProgressFn progress,
                  const std::atomic<bool>* cancel, std::string* err);

GeoDbStatus geoip_status(const std::string& dir, GeoKind kind);
bool geoip_delete(const std::string& dir, GeoKind kind);

}  // namespace tz
