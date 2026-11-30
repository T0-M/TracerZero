#include "store/export.hpp"

#include <ctime>
#include <nlohmann/json.hpp>
#include <sstream>

#include "store/fsutil.hpp"

namespace tz {

using nlohmann::json;

namespace {
json rtt(double v) { return v >= 0 ? json(std::round(v * 1000) / 1000) : json(nullptr); }

std::string csv_field(const std::string& s) {
    if (s.find_first_of(",\"\n") == std::string::npos) return s;
    std::string o = "\"";
    for (char c : s) {
        if (c == '"') o += '"';
        o += c;
    }
    return o + "\"";
}

std::string safe_name(const std::string& s) {
    std::string o;
    for (char c : s) o += (isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-') ? c : '_';
    return o.empty() ? "trace" : o;
}
}  // namespace

json trace_to_json(const TraceRecord& r) {
    json hops = json::array();
    for (const auto& h : r.hops) {
        json jh = {{"ttl", h.hop.ttl},
                   {"ip", h.addr.valid() ? json(h.addr.str()) : json(nullptr)},
                   {"hostname", h.hostname},
                   {"class", to_string(h.cls)},
                   {"sent", h.hop.stats.sent()},
                   {"received", h.hop.stats.received()},
                   {"loss_pct", std::round(h.hop.stats.loss_pct() * 10) / 10},
                   {"rtt_min", rtt(h.hop.stats.min())},
                   {"rtt_avg", rtt(h.hop.stats.avg())},
                   {"rtt_max", rtt(h.hop.stats.max())},
                   {"jitter", rtt(h.hop.stats.jitter())},
                   {"flag", h.hop.flag},
                   {"destination", h.hop.is_destination},
                   {"flagged", h.flagged()}};
        if (h.hop.addrs.size() > 1) {
            json alts = json::array();
            for (const auto& a : h.hop.addrs) alts.push_back(a.addr.str());
            jh["addresses"] = alts;
        }
        if (!h.geo.empty()) {
            json g = {{"country", h.geo.country_iso}, {"city", h.geo.city}, {"region", h.geo.region}};
            if (h.geo.has_location) g["lat"] = h.geo.lat, g["lon"] = h.geo.lon;
            if (h.geo.asn) g["asn"] = h.geo.asn, g["as_org"] = h.geo.as_org;
            if (h.geo_suspect) g["plausible"] = false;  // too far for the RTT: likely anycast
            jh["geo"] = g;
        }
        if (h.vt_ip) jh["virustotal_ip"] = verdict_to_json(*h.vt_ip);
        if (h.vt_domain) jh["virustotal_domain"] = verdict_to_json(*h.vt_domain);
        hops.push_back(jh);
    }
    return {{"tool", "TracerZero"},
            {"version", TZ_VERSION},
            {"target", r.target},
            {"destination", r.destination.str()},
            {"protocol", r.protocol},
            {"interface", r.interface},
            {"started_at", r.started_at},
            {"hops", hops}};
}

std::string trace_to_csv(const TraceRecord& r) {
    std::ostringstream o;
    o << "ttl,ip,hostname,loss_pct,rtt_min,rtt_avg,rtt_max,country,city,lat,lon,asn,as_org,vt_status,vt_malicious,flag\n";
    for (const auto& h : r.hops) {
        auto num = [](double v) { return v >= 0 ? std::to_string(v) : std::string(); };
        const VtVerdict* vt = h.vt_ip ? &*h.vt_ip : h.vt_domain ? &*h.vt_domain : nullptr;
        if (h.vt_domain && h.vt_domain->flagged()) vt = &*h.vt_domain;
        o << h.hop.ttl << ',' << (h.addr.valid() ? h.addr.str() : "") << ',' << csv_field(h.hostname) << ','
          << h.hop.stats.loss_pct() << ',' << num(h.hop.stats.min()) << ',' << num(h.hop.stats.avg()) << ','
          << num(h.hop.stats.max()) << ',' << h.geo.country_iso << ',' << csv_field(h.geo.city) << ','
          << (h.geo.has_location ? std::to_string(h.geo.lat) : "") << ','
          << (h.geo.has_location ? std::to_string(h.geo.lon) : "") << ','
          << (h.geo.asn ? std::to_string(h.geo.asn) : "") << ',' << csv_field(h.geo.as_org) << ','
          << (vt ? to_string(vt->status) : "") << ',' << (vt ? std::to_string(vt->malicious) : "") << ','
          << h.hop.flag << '\n';
    }
    return o.str();
}

std::string export_trace(const TraceRecord& r, const std::string& dir, std::string* err) {
    if (!make_dirs(dir)) {
        if (err) *err = "cannot create " + dir;
        return {};
    }
    std::time_t t = r.started_at ? std::time_t(r.started_at) : std::time(nullptr);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", std::localtime(&t));
    std::string base = dir + "/" + safe_name(r.target) + "-" + stamp;
    if (!write_file_atomic(base + ".json", trace_to_json(r).dump(2) + "\n", 0644) ||
        !write_file_atomic(base + ".csv", trace_to_csv(r), 0644)) {
        if (err) *err = "cannot write export files";
        return {};
    }
    return base;
}

}  // namespace tz
