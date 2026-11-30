#include "trace_model.hpp"

namespace tz {

TraceModel::TraceModel(const Config& cfg, GeoService* geo, IntelService* intel)
    : cfg_(cfg), geo_(geo), intel_(intel), resolver_(std::make_unique<Resolver>(3)) {
    if (intel_) intel_->set_callback([this](const VtVerdict& v) { on_verdict(v); });
    if (geo_) geo_->set_callback([this](const IpAddr& ip, const GeoInfo& g) { on_geo(ip, g); });
}

TraceModel::~TraceModel() {
    // Tear down everything that can call back into us before members die.
    if (intel_) intel_->set_callback(nullptr);  // blocks until an in-flight callback ends
    if (geo_) geo_->set_callback(nullptr);
    stop();
    wait();
    resolver_.reset();
}

bool TraceModel::start(const std::string& target) {
    stop();
    wait();
    {
        std::lock_guard<std::mutex> lk(mu_);
        target_ = target;
    }
    if (intel_) intel_->clear_queue();
    session_ = std::make_unique<TraceSession>(cfg_.trace_options(target));
    session_->start([this](const TraceEvent& e) { on_event(e); });

    // The target's own domain is the most useful VirusTotal check.
    if (intel_ && !IpAddr::parse(target)) {
        if (auto v = intel_->request(IntelKind::Domain, target, 2000)) on_verdict(*v);
    }
    bump();
    return true;
}

void TraceModel::stop() {
    if (session_) session_->stop();
}

void TraceModel::wait() {
    if (session_) session_->wait();
}

bool TraceModel::running() const { return session_ && session_->running(); }

int TraceModel::cycles() const { return session_ ? session_->cycles() : 0; }

std::string TraceModel::target() const {
    std::lock_guard<std::mutex> lk(mu_);
    return target_;
}

IpAddr TraceModel::destination() const { return session_ ? session_->destination() : IpAddr{}; }

std::string TraceModel::error() const { return session_ ? session_->last_error() : std::string(); }

std::optional<VtVerdict> TraceModel::target_verdict() const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = verdicts_.find({int(IntelKind::Domain), target_});
    if (it == verdicts_.end()) return std::nullopt;
    return it->second;
}

void TraceModel::on_event(const TraceEvent& e) {
    if (e.type == TraceEvent::ProbeResult && e.addr.valid()) {
        bool fresh;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fresh = geos_.find(e.addr) == geos_.end();
            if (fresh) geos_[e.addr] = GeoInfo{};
        }
        if (fresh) {
            // Offline/cached answers come back now; online ones via on_geo().
            if (geo_)
                if (auto g = geo_->lookup(e.addr)) on_geo(e.addr, *g);
            on_new_addr(e.addr, e.ttl);
        }
    }
    bump();
}

void TraceModel::on_new_addr(const IpAddr& a, int ttl) {
    if (cfg_.trace.reverse_dns && !cfg_.net.offline) {
        resolver_->lookup(a, [this, ttl](const IpAddr& ip, const std::string& name) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                names_[ip] = name;
            }
            if (intel_ && cfg_.intel.check_hop_hostnames && !name.empty() && !cfg_.intel.destination_only) {
                if (auto v = intel_->request(IntelKind::Domain, name, ttl)) on_verdict(*v);
            }
            bump();
        });
    }
    if (intel_) {
        bool is_dest = a == destination();
        if (cfg_.intel.destination_only && !is_dest) return;
        // Destination first, then hops nearest to it.
        int prio = is_dest ? 1000 : ttl;
        if (auto v = intel_->request(IntelKind::Ip, a.str(), prio)) on_verdict(*v);
    }
}

void TraceModel::on_verdict(const VtVerdict& v) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        verdicts_[{int(v.kind), v.key}] = v;
    }
    bump();
}

void TraceModel::on_geo(const IpAddr& ip, const GeoInfo& g) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        geos_[ip] = g;
    }
    bump();
}

void TraceModel::recheck(const IpAddr& ip) {
    if (!intel_) return;
    intel_->request(IntelKind::Ip, ip.str(), 5000, true);
    std::string name;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = names_.find(ip);
        if (it != names_.end()) name = it->second;
    }
    if (!name.empty() && cfg_.intel.check_hop_hostnames) intel_->request(IntelKind::Domain, name, 5000, true);
}

std::vector<HopView> TraceModel::hops() const {
    std::vector<Hop> raw = session_ ? session_->snapshot() : std::vector<Hop>{};
    std::vector<HopView> out;
    out.reserve(raw.size());
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& h : raw) {
        HopView v;
        v.hop = h;
        v.addr = h.primary();
        if (v.addr.valid()) {
            v.cls = classify(v.addr);
            if (auto it = names_.find(v.addr); it != names_.end()) v.hostname = it->second;
            if (auto it = geos_.find(v.addr); it != geos_.end()) v.geo = it->second;
            if (auto it = verdicts_.find({int(IntelKind::Ip), v.addr.str()}); it != verdicts_.end())
                v.vt_ip = it->second;
            if (!v.hostname.empty())
                if (auto it = verdicts_.find({int(IntelKind::Domain), v.hostname}); it != verdicts_.end())
                    v.vt_domain = it->second;
        }
        out.push_back(std::move(v));
    }
    // The destination hop also carries the target-domain verdict.
    if (!out.empty() && out.back().hop.is_destination && !IpAddr::parse(target_)) {
        if (auto it = verdicts_.find({int(IntelKind::Domain), target_}); it != verdicts_.end())
            out.back().vt_domain = it->second;
        if (out.back().hostname.empty()) out.back().hostname = target_;
    }
    return out;
}

bool TraceModel::home_location(double& lat, double& lon) const {
    if (!cfg_.map.home_auto) {
        lat = cfg_.map.home_lat;
        lon = cfg_.map.home_lon;
        return true;
    }
    for (const auto& h : hops()) {
        if (h.addr.valid() && h.cls == IpClass::Public && h.geo.has_location) {
            lat = h.geo.lat;
            lon = h.geo.lon;
            return true;
        }
    }
    return false;
}

}  // namespace tz
