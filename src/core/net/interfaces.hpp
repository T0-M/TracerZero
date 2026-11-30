#pragma once
#include <string>
#include <vector>

#include "net/ipaddr.hpp"

namespace tz {

struct NetInterface {
    std::string name;
    bool up = false;
    bool running = false;
    bool loopback = false;
    std::vector<IpAddr> v4;
    std::vector<IpAddr> v6;  // global first, link-local last

    // Short label for the UI, e.g. "wlan0  192.168.1.23".
    std::string label() const;
};

// All interfaces with at least one address, loopback last.
std::vector<NetInterface> list_interfaces();

// Find an interface by name (empty name = none / let the kernel choose).
const NetInterface* find_interface(const std::vector<NetInterface>& all, const std::string& name);

// Best source address on `iface` for the given family, or invalid if none.
IpAddr source_address(const NetInterface& iface, int family);

}  // namespace tz
