#pragma once
// Reads every keyboard under /dev/input without grabbing it (the launcher
// keeps working) and turns raw records into KeyEvents.
#include <deque>
#include <memory>
#include <string>
#include <vector>

#include "keys.hpp"

namespace tzapp {

class KeyboardInput {
public:
    KeyboardInput() = default;
    ~KeyboardInput();

    // Opens one device, or scans /dev/input/event* when path is empty.
    // Returns the number of keyboards opened.
    int open(const std::string& path = "");

    // Adds an already-open fd (tests feed a pipe). Takes ownership.
    void add_fd(int fd, bool builtin, const std::string& name = "test");

    // Non-blocking: drains pending records (bounded per call).
    void poll(std::deque<KeyEvent>& out);

    size_t device_count() const { return devs_.size(); }

private:
    struct Device {
        int fd = -1;
        std::string name;
        KeyDecoder decoder{false};
        bool dropping = false;
    };
    std::vector<std::unique_ptr<Device>> devs_;
};

}  // namespace tzapp
