#include "enrich/geodb.hpp"

#include <maxminddb.h>

#include <cstring>

namespace tz {

namespace {
std::string get_str(MMDB_lookup_result_s& res, const char* const* path) {
    MMDB_entry_data_s d;
    if (MMDB_aget_value(&res.entry, &d, path) != MMDB_SUCCESS || !d.has_data) return {};
    if (d.type != MMDB_DATA_TYPE_UTF8_STRING) return {};
    return std::string(d.utf8_string, d.data_size);
}

bool get_double(MMDB_lookup_result_s& res, const char* const* path, double& out) {
    MMDB_entry_data_s d;
    if (MMDB_aget_value(&res.entry, &d, path) != MMDB_SUCCESS || !d.has_data) return false;
    if (d.type == MMDB_DATA_TYPE_DOUBLE) out = d.double_value;
    else if (d.type == MMDB_DATA_TYPE_FLOAT) out = d.float_value;
    else return false;
    return true;
}

bool get_uint(MMDB_lookup_result_s& res, const char* const* path, uint32_t& out) {
    MMDB_entry_data_s d;
    if (MMDB_aget_value(&res.entry, &d, path) != MMDB_SUCCESS || !d.has_data) return false;
    switch (d.type) {
        case MMDB_DATA_TYPE_UINT16: out = d.uint16; return true;
        case MMDB_DATA_TYPE_UINT32: out = d.uint32; return true;
        case MMDB_DATA_TYPE_INT32: out = uint32_t(d.int32); return true;
        case MMDB_DATA_TYPE_UINT64: out = uint32_t(d.uint64); return true;
        default: return false;
    }
}
}  // namespace

MmdbFile::MmdbFile() : db_(new MMDB_s) { std::memset(db_.get(), 0, sizeof(MMDB_s)); }
MmdbFile::~MmdbFile() { close(); }

bool MmdbFile::open(const std::string& path, std::string* err) {
    close();
    int rc = MMDB_open(path.c_str(), MMDB_MODE_MMAP, db_.get());
    if (rc != MMDB_SUCCESS) {
        if (err) *err = MMDB_strerror(rc);
        return false;
    }
    open_ = true;
    path_ = path;
    return true;
}

void MmdbFile::close() {
    if (open_) MMDB_close(db_.get());
    open_ = false;
    path_.clear();
}

std::string MmdbFile::database_type() const {
    return open_ && db_->metadata.database_type ? db_->metadata.database_type : "";
}

uint64_t MmdbFile::build_epoch() const { return open_ ? db_->metadata.build_epoch : 0; }

bool MmdbFile::lookup(const IpAddr& ip, GeoInfo& out) const {
    if (!open_) return false;
    sockaddr_storage ss{};
    ip.to_sockaddr(ss);
    int mmdb_err = 0;
    MMDB_lookup_result_s res =
        MMDB_lookup_sockaddr(db_.get(), reinterpret_cast<sockaddr*>(&ss), &mmdb_err);
    if (mmdb_err != MMDB_SUCCESS || !res.found_entry) return false;

    static const char* const p_lat[] = {"location", "latitude", nullptr};
    static const char* const p_lon[] = {"location", "longitude", nullptr};
    static const char* const p_iso[] = {"country", "iso_code", nullptr};
    static const char* const p_country[] = {"country", "names", "en", nullptr};
    static const char* const p_city[] = {"city", "names", "en", nullptr};
    static const char* const p_region[] = {"subdivisions", "0", "names", "en", nullptr};
    static const char* const p_asn[] = {"autonomous_system_number", nullptr};
    static const char* const p_org[] = {"autonomous_system_organization", nullptr};

    double lat, lon;
    if (get_double(res, p_lat, lat) && get_double(res, p_lon, lon)) {
        out.lat = lat;
        out.lon = lon;
        out.has_location = true;
    }
    if (out.country_iso.empty()) out.country_iso = get_str(res, p_iso);
    if (out.country.empty()) out.country = get_str(res, p_country);
    if (out.city.empty()) out.city = get_str(res, p_city);
    if (out.region.empty()) out.region = get_str(res, p_region);
    uint32_t asn;
    if (get_uint(res, p_asn, asn)) out.asn = asn;
    if (out.as_org.empty()) out.as_org = get_str(res, p_org);
    return true;
}

bool GeoDb::open_dir(const std::string& dir) {
    open_city(dir + "/city.mmdb");
    open_asn(dir + "/asn.mmdb");
    open_country(dir + "/country.mmdb");
    return any();
}

bool GeoDb::open_city(const std::string& p, std::string* e) {
    std::lock_guard<std::mutex> lk(mu_);
    return city_.open(p, e);
}
bool GeoDb::open_asn(const std::string& p, std::string* e) {
    std::lock_guard<std::mutex> lk(mu_);
    return asn_.open(p, e);
}
bool GeoDb::open_country(const std::string& p, std::string* e) {
    std::lock_guard<std::mutex> lk(mu_);
    return country_.open(p, e);
}

void GeoDb::close_all() {
    std::lock_guard<std::mutex> lk(mu_);
    city_.close();
    asn_.close();
    country_.close();
}

GeoInfo GeoDb::lookup(const IpAddr& ip) const {
    std::lock_guard<std::mutex> lk(mu_);
    GeoInfo g;
    city_.lookup(ip, g);
    if (g.country_iso.empty()) country_.lookup(ip, g);
    asn_.lookup(ip, g);
    return g;
}

}  // namespace tz
