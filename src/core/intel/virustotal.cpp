#include "intel/virustotal.hpp"

#include <ctime>
#include <nlohmann/json.hpp>

namespace tz {

const char* to_string(IntelKind k) { return k == IntelKind::Domain ? "domain" : "ip"; }

const char* to_string(VtVerdict::Status s) {
    switch (s) {
        case VtVerdict::Unknown: return "unknown";
        case VtVerdict::Clean: return "clean";
        case VtVerdict::Suspicious: return "suspicious";
        case VtVerdict::Malicious: return "malicious";
        case VtVerdict::NotFound: return "not_found";
        case VtVerdict::Error: return "error";
    }
    return "?";
}

namespace {
VtVerdict::Status status_from(const std::string& s) {
    if (s == "clean") return VtVerdict::Clean;
    if (s == "suspicious") return VtVerdict::Suspicious;
    if (s == "malicious") return VtVerdict::Malicious;
    if (s == "not_found") return VtVerdict::NotFound;
    if (s == "error") return VtVerdict::Error;
    return VtVerdict::Unknown;
}
}  // namespace

VtVerdict parse_vt_response(IntelKind kind, const std::string& key, int http_status,
                            const std::string& body, int threshold) {
    VtVerdict v;
    v.kind = kind;
    v.key = key;
    v.http_status = http_status;
    v.fetched_at = int64_t(std::time(nullptr));
    if (threshold < 1) threshold = 1;

    nlohmann::json j;
    try {
        if (!body.empty()) j = nlohmann::json::parse(body);
    } catch (...) {
    }
    std::string err_code;
    if (j.is_object() && j.contains("error") && j["error"].is_object())
        err_code = j["error"].value("code", "");

    if (http_status == 404 || err_code == "NotFoundError") {
        v.status = VtVerdict::NotFound;
        return v;
    }
    if (http_status != 200) {
        v.status = VtVerdict::Error;
        if (http_status == 401 || err_code == "WrongCredentialsError" || err_code == "AuthenticationRequiredError")
            v.error = "VirusTotal rejected the API key";
        else if (http_status == 429 || err_code == "QuotaExceededError")
            v.error = "VirusTotal quota exceeded";
        else if (http_status == 0)
            v.error = "network error";
        else
            v.error = "VirusTotal HTTP " + std::to_string(http_status) + (err_code.empty() ? "" : " " + err_code);
        return v;
    }
    try {
        const auto& a = j.at("data").at("attributes");
        if (a.contains("last_analysis_stats")) {
            const auto& s = a["last_analysis_stats"];
            v.malicious = s.value("malicious", 0);
            v.suspicious = s.value("suspicious", 0);
            v.harmless = s.value("harmless", 0);
            v.undetected = s.value("undetected", 0);
            v.timeout = s.value("timeout", 0);
        }
        v.reputation = a.value("reputation", 0);
        v.last_analysis_date = a.value("last_analysis_date", int64_t(0));
        v.as_owner = a.value("as_owner", "");
        v.country = a.value("country", "");
    } catch (...) {
        v.status = VtVerdict::Error;
        v.error = "unexpected VirusTotal response";
        return v;
    }
    if (v.malicious >= threshold) v.status = VtVerdict::Malicious;
    else if (v.malicious > 0 || v.suspicious > 0) v.status = VtVerdict::Suspicious;
    else v.status = VtVerdict::Clean;
    return v;
}

nlohmann::json verdict_to_json(const VtVerdict& v) {
    return {{"status", to_string(v.status)},  {"kind", to_string(v.kind)},
            {"key", v.key},                   {"malicious", v.malicious},
            {"suspicious", v.suspicious},     {"harmless", v.harmless},
            {"undetected", v.undetected},     {"timeout", v.timeout},
            {"reputation", v.reputation},     {"last_analysis_date", v.last_analysis_date},
            {"fetched_at", v.fetched_at},     {"as_owner", v.as_owner},
            {"country", v.country}};
}

VtVerdict verdict_from_json(const nlohmann::json& j) {
    VtVerdict v;
    v.status = status_from(j.value("status", ""));
    v.kind = j.value("kind", "ip") == "domain" ? IntelKind::Domain : IntelKind::Ip;
    v.key = j.value("key", "");
    v.malicious = j.value("malicious", 0);
    v.suspicious = j.value("suspicious", 0);
    v.harmless = j.value("harmless", 0);
    v.undetected = j.value("undetected", 0);
    v.timeout = j.value("timeout", 0);
    v.reputation = j.value("reputation", 0);
    v.last_analysis_date = j.value("last_analysis_date", int64_t(0));
    v.fetched_at = j.value("fetched_at", int64_t(0));
    v.as_owner = j.value("as_owner", "");
    v.country = j.value("country", "");
    v.http_status = 200;
    return v;
}

VtClient::VtClient(HttpClient& http, std::string api_key, std::string base)
    : http_(http), key_(std::move(api_key)), base_(std::move(base)) {}

VtVerdict VtClient::check(IntelKind kind, const std::string& key, int threshold) {
    if (key_.empty()) {
        VtVerdict v;
        v.kind = kind;
        v.key = key;
        v.status = VtVerdict::Error;
        v.error = "no VirusTotal API key set";
        return v;
    }
    HttpRequest req;
    req.url = base_ + (kind == IntelKind::Ip ? "/ip_addresses/" : "/domains/") + url_escape(key);
    req.headers = {{"x-apikey", key_}, {"accept", "application/json"}};
    req.proxy = proxy_;
    req.timeout_s = 15;
    HttpResponse r = http_.get(req);
    return parse_vt_response(kind, key, int(r.status), r.body, threshold);
}

}  // namespace tz
