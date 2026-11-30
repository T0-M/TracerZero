#pragma once
#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "enrich/geo_service.hpp"
#include "enrich/resolver.hpp"
#include "intel/intel_service.hpp"
#include "net/ipclass.hpp"
#include "probe/trace_session.hpp"
#include "store/config.hpp"

namespace tz {

// Everything the UI shows for one hop.
struct HopView {
    Hop hop;
    IpAddr addr;                      // primary responder (invalid if silent)
    IpClass cls = IpClass::Reserved;
    std::string hostname;             // rDNS
    GeoInfo geo;
    std::optional<VtVerdict> vt_ip;
    std::optional<VtVerdict> vt_domain;
    bool geo_suspect = false;  // answers too fast for its GeoIP location (likely anycast)

    bool flagged() const {
        return (vt_ip && vt_ip->flagged()) || (vt_domain && vt_domain->flagged());
    }
    bool suspicious() const {
        auto s = [](const std::optional<VtVerdict>& v) { return v && v->status == VtVerdict::Suspicious; };
        return !flagged() && (s(vt_ip) || s(vt_domain));
    }
    std::string label() const { return !hostname.empty() ? hostname : addr.str(); }
};

// Joins a TraceSession with rDNS, GeoIP and VirusTotal. Thread-safe; the UI
// polls hops() whenever revision() changes.
class TraceModel {
public:
    TraceModel(const Config& cfg, GeoService* geo, IntelService* intel);
    ~TraceModel();

    bool start(const std::string& target);
    void stop();
    void wait();
    bool running() const;

    std::vector<HopView> hops() const;
    std::string target() const;
    IpAddr destination() const;
    std::optional<VtVerdict> target_verdict() const;   // the target's domain
    std::string error() const;
    uint64_t revision() const { return rev_; }
    int cycles() const;

    // Re-check one hop with VirusTotal now (bypasses the cache).
    void recheck(const IpAddr& ip);

    // Best guess at where "home" is: from config, or the first public hop
    // with a location (private hops are pinned there on the map).
    bool home_location(double& lat, double& lon) const;

private:
    void on_event(const TraceEvent& e);
    void on_new_addr(const IpAddr& a, int ttl);
    void on_verdict(const VtVerdict& v);
    void on_geo(const IpAddr& ip, const GeoInfo& g);
    void bump() { ++rev_; }

    Config cfg_;
    GeoService* geo_;
    IntelService* intel_;
    std::unique_ptr<Resolver> resolver_;
    std::unique_ptr<TraceSession> session_;

    mutable std::mutex mu_;
    std::string target_;
    std::map<IpAddr, std::string> names_;
    std::map<IpAddr, GeoInfo> geos_;
    std::map<std::pair<int, std::string>, VtVerdict> verdicts_;
    std::atomic<uint64_t> rev_{0};
};

}  // namespace tz
