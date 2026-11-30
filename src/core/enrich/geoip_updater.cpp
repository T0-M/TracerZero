#include "enrich/geoip_updater.hpp"

#include <sys/stat.h>

#include <cstdio>
#include <ctime>
#include <fstream>
#include <nlohmann/json.hpp>

#include "enrich/geodb.hpp"
#include "net/gunzip.hpp"
#include "net/tar.hpp"
#include "store/fsutil.hpp"

namespace tz {

const char* to_string(GeoSource s) { return s == GeoSource::MaxMind ? "maxmind" : "dbip"; }

const char* to_string(GeoKind k) {
    switch (k) {
        case GeoKind::City: return "city";
        case GeoKind::Asn: return "asn";
        case GeoKind::Country: return "country";
    }
    return "?";
}

bool parse_geo_kind(const std::string& s, GeoKind& out) {
    if (s == "city") out = GeoKind::City;
    else if (s == "asn") out = GeoKind::Asn;
    else if (s == "country") out = GeoKind::Country;
    else return false;
    return true;
}

bool parse_geo_source(const std::string& s, GeoSource& out) {
    if (s == "dbip" || s == "db-ip") out = GeoSource::DbIp;
    else if (s == "maxmind" || s == "geolite2") out = GeoSource::MaxMind;
    else return false;
    return true;
}

std::string geo_filename(GeoKind kind) { return std::string(to_string(kind)) + ".mmdb"; }

std::vector<std::string> dbip_urls(GeoKind kind, int year, int month) {
    std::vector<std::string> out;
    for (int i = 0; i < 2; ++i) {
        int y = year, m = month - i;
        if (m < 1) {
            m += 12;
            y -= 1;
        }
        char buf[160];
        std::snprintf(buf, sizeof buf, "https://download.db-ip.com/free/dbip-%s-lite-%04d-%02d.mmdb.gz",
                      to_string(kind), y, m);
        out.emplace_back(buf);
    }
    return out;
}

std::string maxmind_url(GeoKind kind) {
    const char* ed = kind == GeoKind::City ? "GeoLite2-City" : kind == GeoKind::Asn ? "GeoLite2-ASN" : "GeoLite2-Country";
    return std::string("https://download.maxmind.com/geoip/databases/") + ed + "/download?suffix=tar.gz";
}

namespace {
std::string version_from_dbip_url(const std::string& url) {
    // ...-lite-YYYY-MM.mmdb.gz
    auto p = url.rfind("-lite-");
    if (p == std::string::npos) return {};
    return url.substr(p + 6, 7);
}

void write_meta(const std::string& dir, GeoKind kind, const GeoDbStatus& st) {
    nlohmann::json j = {{"source", st.source},
                        {"version", st.version},
                        {"size", st.size},
                        {"installed_at", st.installed_at}};
    std::ofstream(dir + "/" + to_string(kind) + ".json") << j.dump(2);
}
}  // namespace

bool update_geoip(HttpClient& http, const GeoUpdateOptions& opts, ProgressFn progress,
                  const std::atomic<bool>* cancel, std::string* err) {
    if (!make_dirs(opts.dir)) {
        if (err) *err = "cannot create " + opts.dir;
        return false;
    }
    const std::string final_path = opts.dir + "/" + geo_filename(opts.kind);
    const std::string dl_path = opts.dir + "/." + to_string(opts.kind) + ".download";
    const std::string tmp_path = opts.dir + "/." + to_string(opts.kind) + ".mmdb.tmp";

    std::vector<std::string> urls;
    if (opts.source == GeoSource::DbIp) {
        std::time_t now = std::time(nullptr);
        std::tm tm{};
        gmtime_r(&now, &tm);
        urls = dbip_urls(opts.kind, tm.tm_year + 1900, tm.tm_mon + 1);
    } else {
        if (opts.maxmind_account.empty() || opts.maxmind_key.empty()) {
            if (err) *err = "MaxMind needs an account ID and licence key (Settings > GeoIP data)";
            return false;
        }
        urls = {maxmind_url(opts.kind)};
    }

    HttpResponse resp;
    std::string used_url;
    for (const auto& u : urls) {
        HttpRequest req;
        req.url = u;
        req.proxy = opts.proxy;
        req.timeout_s = 0;  // large file on a slow link
        if (opts.source == GeoSource::MaxMind) req.userpwd = opts.maxmind_account + ":" + opts.maxmind_key;
        resp = http.download(req, dl_path, progress, cancel);
        if (resp.ok()) {
            used_url = u;
            break;
        }
        if (cancel && cancel->load()) break;
    }
    if (!resp.ok()) {
        std::remove(dl_path.c_str());
        if (err) {
            if (cancel && cancel->load()) *err = "cancelled";
            else if (resp.status == 401) *err = "MaxMind rejected the account ID or licence key";
            else if (resp.status) *err = "download failed: HTTP " + std::to_string(resp.status);
            else *err = "download failed: " + resp.error;
        }
        return false;
    }

    std::string e;
    bool ok = opts.source == GeoSource::DbIp ? gunzip_file(dl_path, tmp_path, &e)
                                             : tar_extract_suffix(dl_path, ".mmdb", tmp_path, &e);
    std::remove(dl_path.c_str());
    if (!ok) {
        if (err) *err = "decompress failed: " + e;
        return false;
    }

    GeoDbStatus st;
    {
        MmdbFile test;
        if (!test.open(tmp_path, &e)) {
            std::remove(tmp_path.c_str());
            if (err) *err = "downloaded file is not a valid database: " + e;
            return false;
        }
        st.source = to_string(opts.source);
        if (opts.source == GeoSource::DbIp) {
            st.version = version_from_dbip_url(used_url);
        } else {
            std::time_t t = std::time_t(test.build_epoch());
            char buf[16];
            std::strftime(buf, sizeof buf, "%Y-%m-%d", std::gmtime(&t));
            st.version = buf;
        }
    }
    if (std::rename(tmp_path.c_str(), final_path.c_str()) != 0) {
        std::remove(tmp_path.c_str());
        if (err) *err = "cannot install database";
        return false;
    }
    struct stat sb {};
    if (stat(final_path.c_str(), &sb) == 0) st.size = uint64_t(sb.st_size);
    st.installed_at = int64_t(std::time(nullptr));
    write_meta(opts.dir, opts.kind, st);
    return true;
}

GeoDbStatus geoip_status(const std::string& dir, GeoKind kind) {
    GeoDbStatus st;
    st.path = dir + "/" + geo_filename(kind);
    struct stat sb {};
    if (stat(st.path.c_str(), &sb) != 0) return st;
    st.installed = true;
    st.size = uint64_t(sb.st_size);
    std::ifstream in(dir + "/" + to_string(kind) + ".json");
    if (in) {
        try {
            auto j = nlohmann::json::parse(in);
            st.source = j.value("source", "");
            st.version = j.value("version", "");
            st.installed_at = j.value("installed_at", int64_t(0));
        } catch (...) {
        }
    }
    return st;
}

bool geoip_delete(const std::string& dir, GeoKind kind) {
    bool ok = std::remove((dir + "/" + geo_filename(kind)).c_str()) == 0;
    std::remove((dir + "/" + to_string(kind) + ".json").c_str());
    return ok;
}

}  // namespace tz
