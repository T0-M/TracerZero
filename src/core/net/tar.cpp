#include "net/tar.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace tz {

namespace {
uint64_t parse_octal(const char* p, size_t n) {
    // GNU base-256 encoding for large files.
    if (static_cast<unsigned char>(p[0]) & 0x80) {
        uint64_t v = static_cast<unsigned char>(p[0]) & 0x7F;
        for (size_t i = 1; i < n; ++i) v = (v << 8) | static_cast<unsigned char>(p[i]);
        return v;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < n && p[i]; ++i) {
        if (p[i] == ' ') continue;
        if (p[i] < '0' || p[i] > '7') break;
        v = v * 8 + uint64_t(p[i] - '0');
    }
    return v;
}

bool ends_with(const std::string& s, const std::string& suf) {
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

bool read_full(gzFile f, char* buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        int r = gzread(f, buf + got, unsigned(n - got));
        if (r <= 0) return false;
        got += size_t(r);
    }
    return true;
}
}  // namespace

bool tar_extract_suffix(const std::string& archive, const std::string& suffix,
                        const std::string& out_path, std::string* err) {
    // gzopen transparently reads uncompressed files too.
    gzFile f = gzopen(archive.c_str(), "rb");
    if (!f) {
        if (err) *err = "cannot open " + archive;
        return false;
    }
    char hdr[512];
    std::string long_name;
    std::vector<char> buf(1 << 16);
    while (read_full(f, hdr, 512)) {
        bool zero = true;
        for (char c : hdr) zero = zero && c == 0;
        if (zero) break;  // end of archive

        std::string name = long_name.empty() ? std::string(hdr, strnlen(hdr, 100)) : long_name;
        long_name.clear();
        if (std::memcmp(hdr + 257, "ustar", 5) == 0 && hdr[345]) {
            std::string prefix(hdr + 345, strnlen(hdr + 345, 155));
            name = prefix + "/" + name;
        }
        uint64_t size = parse_octal(hdr + 124, 12);
        char type = hdr[156];
        uint64_t padded = (size + 511) & ~uint64_t(511);

        if (type == 'L') {  // GNU long name: next block(s) hold the name
            std::vector<char> nm(padded);
            if (!read_full(f, nm.data(), padded)) break;
            long_name.assign(nm.data(), strnlen(nm.data(), size));
            continue;
        }
        if ((type == '0' || type == '\0') && ends_with(name, suffix)) {
            FILE* out = std::fopen(out_path.c_str(), "wb");
            if (!out) {
                gzclose(f);
                if (err) *err = "cannot write " + out_path;
                return false;
            }
            uint64_t left = size;
            bool ok = true;
            while (left > 0) {
                size_t chunk = size_t(std::min<uint64_t>(left, buf.size()));
                if (!read_full(f, buf.data(), chunk) || std::fwrite(buf.data(), 1, chunk, out) != chunk) {
                    ok = false;
                    break;
                }
                left -= chunk;
            }
            std::fclose(out);
            gzclose(f);
            if (!ok) {
                std::remove(out_path.c_str());
                if (err) *err = "truncated archive or write failure";
            }
            return ok;
        }
        // Skip this entry's data.
        uint64_t left = padded;
        while (left > 0) {
            size_t chunk = size_t(std::min<uint64_t>(left, buf.size()));
            if (!read_full(f, buf.data(), chunk)) {
                left = 1;
                break;
            }
            left -= chunk;
        }
        if (left) break;
    }
    gzclose(f);
    if (err) *err = "no file ending in " + suffix + " in archive";
    return false;
}

}  // namespace tz
