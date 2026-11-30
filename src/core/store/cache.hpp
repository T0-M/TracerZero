#pragma once
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "intel/virustotal.hpp"

struct sqlite3;

namespace tz {

struct RecentTarget {
    std::string target;
    int hops = 0;
    double last_ms = -1;
    int64_t at = 0;
};

// SQLite-backed store: VirusTotal cache, daily API usage, recent targets.
class Cache {
public:
    Cache() = default;
    ~Cache();
    Cache(const Cache&) = delete;
    Cache& operator=(const Cache&) = delete;

    bool open(const std::string& path, std::string* err = nullptr);  // ":memory:" works
    void close();
    bool is_open() const { return db_ != nullptr; }

    std::optional<VtVerdict> get_verdict(IntelKind kind, const std::string& key, int64_t max_age_s,
                                         int64_t now_s) const;
    void put_verdict(const VtVerdict& v);
    void clear_verdicts();

    // Online GeoIP results, stored as JSON text.
    std::optional<std::string> get_geo(const std::string& ip, int64_t max_age_s, int64_t now_s) const;
    void put_geo(const std::string& ip, const std::string& json, int64_t fetched_at);

    int get_usage(int64_t day) const;
    void set_usage(int64_t day, int count);

    void add_recent(const RecentTarget& r, size_t keep = 20);
    std::vector<RecentTarget> recents(size_t limit = 10) const;

private:
    bool exec(const char* sql) const;
    mutable std::mutex mu_;
    sqlite3* db_ = nullptr;
};

}  // namespace tz
