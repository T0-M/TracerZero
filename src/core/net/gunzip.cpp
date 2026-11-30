#include "net/gunzip.hpp"

#include <zlib.h>

#include <cstdio>
#include <vector>

namespace tz {

bool gunzip_file(const std::string& in_path, const std::string& out_path, std::string* err) {
    gzFile in = gzopen(in_path.c_str(), "rb");
    if (!in) {
        if (err) *err = "cannot open " + in_path;
        return false;
    }
    FILE* out = std::fopen(out_path.c_str(), "wb");
    if (!out) {
        gzclose(in);
        if (err) *err = "cannot write " + out_path;
        return false;
    }
    std::vector<char> buf(1 << 16);
    bool ok = true;
    for (;;) {
        int n = gzread(in, buf.data(), unsigned(buf.size()));
        if (n < 0) {
            int zerr;
            if (err) *err = gzerror(in, &zerr);
            ok = false;
            break;
        }
        if (n == 0) break;
        if (std::fwrite(buf.data(), 1, size_t(n), out) != size_t(n)) {
            if (err) *err = "write failed (disk full?)";
            ok = false;
            break;
        }
    }
    gzclose(in);
    if (std::fclose(out) != 0) ok = false;
    if (!ok) std::remove(out_path.c_str());
    return ok;
}

}  // namespace tz
