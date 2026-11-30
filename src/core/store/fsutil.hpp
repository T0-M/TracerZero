#pragma once
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <string>

namespace tz {

inline std::string home_dir() {
    if (const char* h = std::getenv("HOME"); h && *h) return h;
    if (passwd* pw = getpwuid(getuid())) return pw->pw_dir;
    return "/tmp";
}

inline std::string expand_home(const std::string& p) {
    if (p.size() >= 1 && p[0] == '~') return home_dir() + p.substr(1);
    return p;
}

// XDG locations, overridable for tests with TZ_HOME.
inline std::string config_dir() {
    if (const char* t = std::getenv("TZ_HOME"); t && *t) return std::string(t) + "/config";
    if (const char* x = std::getenv("XDG_CONFIG_HOME"); x && *x) return std::string(x) + "/tracerzero";
    return home_dir() + "/.config/tracerzero";
}

inline std::string data_dir() {
    if (const char* t = std::getenv("TZ_HOME"); t && *t) return std::string(t) + "/data";
    if (const char* x = std::getenv("XDG_DATA_HOME"); x && *x) return std::string(x) + "/tracerzero";
    return home_dir() + "/.local/share/tracerzero";
}

inline bool make_dirs(const std::string& path, mode_t mode = 0700) {
    if (path.empty()) return false;
    std::string cur;
    for (size_t i = 0; i <= path.size(); ++i) {
        if (i == path.size() || path[i] == '/') {
            if (!cur.empty() && mkdir(cur.c_str(), mode) != 0 && errno != EEXIST) return false;
        }
        if (i < path.size()) cur += path[i];
    }
    struct stat sb {};
    return stat(path.c_str(), &sb) == 0 && S_ISDIR(sb.st_mode);
}

// Write atomically (temp file + rename) with the given permissions.
inline bool write_file_atomic(const std::string& path, const std::string& data, mode_t mode = 0600) {
    std::string tmp = path + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n <= 0) {
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        off += size_t(n);
    }
    fchmod(fd, mode);
    fsync(fd);
    ::close(fd);
    return ::rename(tmp.c_str(), path.c_str()) == 0;
}

}  // namespace tz
