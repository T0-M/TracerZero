#pragma once
#include <string>

namespace tz {

// Extract the first regular file whose name ends with `suffix` from a
// (possibly gzip-compressed) tar archive. Used for MaxMind GeoLite2
// downloads, which ship as GeoLite2-City_YYYYMMDD/GeoLite2-City.mmdb.
bool tar_extract_suffix(const std::string& archive, const std::string& suffix,
                        const std::string& out_path, std::string* err = nullptr);

}  // namespace tz
