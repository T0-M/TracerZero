#pragma once
#include "net/ipaddr.hpp"

namespace tz {

enum class IpClass {
    Public,
    Private,     // RFC 1918, IPv6 ULA fc00::/7
    Cgnat,       // 100.64.0.0/10
    Loopback,
    LinkLocal,   // 169.254/16, fe80::/10
    Multicast,
    Reserved,    // 0/8, 240/4, documentation, benchmark, etc.
};

IpClass classify(const IpAddr& a);
const char* to_string(IpClass c);

// True when the address will not have meaningful GeoIP data or VirusTotal
// results and should be pinned to the home location on the map.
inline bool is_local_scope(IpClass c) { return c != IpClass::Public; }

}  // namespace tz
