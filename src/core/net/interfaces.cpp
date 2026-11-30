#include "net/interfaces.hpp"

#include <ifaddrs.h>
#include <net/if.h>

#include <algorithm>
#include <map>

#include "net/ipclass.hpp"

namespace tz {

std::string NetInterface::label() const {
    std::string s = name;
    if (!v4.empty())
        s += "  " + v4.front().str();
    else if (!v6.empty())
        s += "  " + v6.front().str();
    if (!up) s += "  (down)";
    return s;
}

std::vector<NetInterface> list_interfaces() {
    std::map<std::string, NetInterface> by_name;
    std::vector<std::string> order;
    ifaddrs* ifa = nullptr;
    if (getifaddrs(&ifa) != 0) return {};
    for (ifaddrs* p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_name) continue;
        auto it = by_name.find(p->ifa_name);
        if (it == by_name.end()) {
            order.push_back(p->ifa_name);
            it = by_name.emplace(p->ifa_name, NetInterface{}).first;
            it->second.name = p->ifa_name;
        }
        NetInterface& ni = it->second;
        ni.up = ni.up || (p->ifa_flags & IFF_UP);
        ni.running = ni.running || (p->ifa_flags & IFF_RUNNING);
        ni.loopback = ni.loopback || (p->ifa_flags & IFF_LOOPBACK);
        if (!p->ifa_addr) continue;
        IpAddr a = IpAddr::from_sockaddr(p->ifa_addr);
        if (a.is_v4()) ni.v4.push_back(a);
        if (a.is_v6()) ni.v6.push_back(a);
    }
    freeifaddrs(ifa);

    std::vector<NetInterface> out;
    for (auto& n : order) {
        NetInterface& ni = by_name[n];
        if (ni.v4.empty() && ni.v6.empty()) continue;
        std::stable_sort(ni.v6.begin(), ni.v6.end(), [](const IpAddr& a, const IpAddr& b) {
            return classify(a) != IpClass::LinkLocal && classify(b) == IpClass::LinkLocal;
        });
        out.push_back(ni);
    }
    std::stable_sort(out.begin(), out.end(), [](const NetInterface& a, const NetInterface& b) {
        return !a.loopback && b.loopback;
    });
    return out;
}

const NetInterface* find_interface(const std::vector<NetInterface>& all, const std::string& name) {
    for (const auto& i : all)
        if (i.name == name) return &i;
    return nullptr;
}

IpAddr source_address(const NetInterface& iface, int family) {
    if (family == AF_INET && !iface.v4.empty()) return iface.v4.front();
    if (family == AF_INET6) {
        for (const auto& a : iface.v6)
            if (classify(a) != IpClass::LinkLocal) return a;
    }
    return {};
}

}  // namespace tz
