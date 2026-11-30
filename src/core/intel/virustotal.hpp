#pragma once
#include <cstdint>
#include <string>

#include <nlohmann/json_fwd.hpp>

#include "net/http.hpp"

namespace tz {

enum class IntelKind { Ip, Domain };
const char* to_string(IntelKind k);

struct VtVerdict {
    enum Status { Unknown, Clean, Suspicious, Malicious, NotFound, Error };
    Status status = Unknown;
    IntelKind kind = IntelKind::Ip;
    std::string key;              // the IP or domain checked
    int malicious = 0, suspicious = 0, harmless = 0, undetected = 0, timeout = 0;
    int reputation = 0;
    int64_t last_analysis_date = 0;
    int64_t fetched_at = 0;       // unix seconds, when we asked VirusTotal
    int http_status = 0;
    std::string error;            // human-readable for Error
    std::string as_owner;         // IP objects include these
    std::string country;

    int engines() const { return malicious + suspicious + harmless + undetected + timeout; }
    bool flagged() const { return status == Malicious; }
    bool cacheable() const { return status != Error && status != Unknown; }
};

const char* to_string(VtVerdict::Status s);

// Turn a VirusTotal v3 /ip_addresses or /domains response into a verdict.
// `threshold` = minimum malicious engine count for a red ring.
VtVerdict parse_vt_response(IntelKind kind, const std::string& key, int http_status,
                            const std::string& body, int threshold);

nlohmann::json verdict_to_json(const VtVerdict& v);
VtVerdict verdict_from_json(const nlohmann::json& j);

class VtClient {
public:
    VtClient(HttpClient& http, std::string api_key, std::string base = "https://www.virustotal.com/api/v3");
    void set_key(std::string k) { key_ = std::move(k); }
    void set_proxy(std::string p) { proxy_ = std::move(p); }
    bool has_key() const { return !key_.empty(); }
    VtVerdict check(IntelKind kind, const std::string& key, int threshold);

private:
    HttpClient& http_;
    std::string key_, base_, proxy_;
};

}  // namespace tz
