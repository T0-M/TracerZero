#include "input.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace tzapp {

namespace {

bool has_key(int fd, int code) {
    unsigned long bits[(KEY_MAX / (sizeof(unsigned long) * 8)) + 1] = {};
    if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(bits)), bits) < 0) return false;
    const int per = int(sizeof(unsigned long) * 8);
    return (bits[code / per] >> (code % per)) & 1UL;
}

bool is_keyboard(int fd) {
    return has_key(fd, KEY_ESC) && (has_key(fd, KEY_A) || has_key(fd, KEY_ENTER));
}

}  // namespace

KeyboardInput::~KeyboardInput() {
    for (auto& d : devs_)
        if (d->fd >= 0) ::close(d->fd);
}

void KeyboardInput::add_fd(int fd, bool builtin, const std::string& name) {
    auto d = std::make_unique<Device>();
    d->fd = fd;
    d->name = name;
    d->decoder = KeyDecoder(builtin);
    devs_.push_back(std::move(d));
}

int KeyboardInput::open(const std::string& path) {
    std::vector<std::string> paths;
    if (!path.empty()) {
        paths.push_back(path);
    } else if (DIR* dir = opendir("/dev/input")) {
        while (auto* e = readdir(dir))
            if (std::strncmp(e->d_name, "event", 5) == 0) paths.push_back(std::string("/dev/input/") + e->d_name);
        closedir(dir);
    }
    int opened = 0;
    for (const auto& p : paths) {
        int fd = ::open(p.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        if (!is_keyboard(fd)) {
            ::close(fd);
            continue;
        }
        char name[128] = {};
        ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name);
        bool builtin = std::strstr(name, "tca8418") != nullptr;
        std::fprintf(stderr, "tracerzero: keyboard %s (%s)%s\n", p.c_str(), name, builtin ? " [built-in]" : "");
        add_fd(fd, builtin, name);
        ++opened;
    }
    return opened;
}

void KeyboardInput::poll(std::deque<KeyEvent>& out) {
    for (auto& d : devs_) {
        if (d->fd < 0) continue;
        input_event ev[32];
        for (int budget = 0; budget < 8; ++budget) {  // at most 256 records per frame
            ssize_t n = ::read(d->fd, ev, sizeof(ev));
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) break;
            if (n <= 0) {  // EOF or unplugged: release everything, go inert
                d->decoder.reset();
                ::close(d->fd);
                d->fd = -1;
                break;
            }
            size_t count = size_t(n) / sizeof(input_event);
            for (size_t i = 0; i < count; ++i) {
                const auto& e = ev[i];
                if (e.type == EV_SYN && e.code == SYN_DROPPED) {
                    d->dropping = true;
                    d->decoder.reset();
                    continue;
                }
                if (d->dropping) {
                    if (e.type == EV_SYN && e.code == SYN_REPORT) d->dropping = false;
                    continue;
                }
                if (e.type != EV_KEY) continue;
                if (auto k = d->decoder.feed(e.code, e.value)) out.push_back(*k);
            }
            if (count < sizeof(ev) / sizeof(ev[0])) break;
        }
    }
}

}  // namespace tzapp
