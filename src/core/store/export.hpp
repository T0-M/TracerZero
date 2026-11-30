#pragma once
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

#include "trace_model.hpp"

namespace tz {

struct TraceRecord {
    std::string target;
    IpAddr destination;
    std::string protocol;
    std::string interface;
    int64_t started_at = 0;  // unix seconds
    std::vector<HopView> hops;
};

nlohmann::json trace_to_json(const TraceRecord& r);
std::string trace_to_csv(const TraceRecord& r);

// Writes <dir>/<target>-<YYYYmmdd-HHMMSS>.{json,csv}; returns the base path.
std::string export_trace(const TraceRecord& r, const std::string& dir, std::string* err = nullptr);

}  // namespace tz
