#pragma once
#include <memory>
#include <mutex>
#include <string>

#include "net/ipaddr.hpp"

struct MMDB_s;

namespace tz {

struct GeoInfo {
    bool has_location = false;
    double lat = 0, lon = 0;
    std::string country_iso;   // "AU"
    std::string country;       // "Australia"
    std::string region;        // "Victoria"
    std::string city;          // "Melbourne"
    uint32_t asn = 0;
    std::string as_org;

    bool empty() const { return !has_location && country_iso.empty() && asn == 0; }
};

// Read-only MaxMind DB reader (works with DB-IP Lite and GeoLite2 files;
// both use the GeoIP2 City/Country/ASN schema). Files are memory-mapped so
// a 130 MB city database costs little RAM on the 512 MB device.
class MmdbFile {
public:
    MmdbFile();
    ~MmdbFile();
    MmdbFile(const MmdbFile&) = delete;
    MmdbFile& operator=(const MmdbFile&) = delete;

    bool open(const std::string& path, std::string* err = nullptr);
    void close();
    bool is_open() const { return open_; }
    const std::string& path() const { return path_; }
    std::string database_type() const;   // e.g. "DBIP-City-Lite"
    uint64_t build_epoch() const;

    // Merge whatever this file knows about `ip` into `out`.
    bool lookup(const IpAddr& ip, GeoInfo& out) const;

private:
    std::unique_ptr<MMDB_s> db_;
    bool open_ = false;
    std::string path_;
};

// City + ASN (+ optional Country fallback) databases behind one call.
class GeoDb {
public:
    bool open_dir(const std::string& dir);   // looks for city.mmdb, asn.mmdb, country.mmdb
    bool open_city(const std::string& path, std::string* err = nullptr);
    bool open_asn(const std::string& path, std::string* err = nullptr);
    bool open_country(const std::string& path, std::string* err = nullptr);
    void close_all();

    bool has_city() const { return city_.is_open(); }
    bool has_asn() const { return asn_.is_open(); }
    bool has_country() const { return country_.is_open(); }
    bool any() const { return has_city() || has_asn() || has_country(); }

    GeoInfo lookup(const IpAddr& ip) const;

private:
    mutable std::mutex mu_;
    MmdbFile city_, asn_, country_;
};

}  // namespace tz
