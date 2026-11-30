#pragma once
#include <string>

namespace tz {

// Decompress a .gz file to `out_path`. Returns false and sets err on failure.
bool gunzip_file(const std::string& in_path, const std::string& out_path, std::string* err = nullptr);

}  // namespace tz
