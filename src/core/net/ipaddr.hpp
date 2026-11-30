#pragma once
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

namespace tz {

// Small value type for an IPv4 or IPv6 address (no port).
struct IpAddr {
    int family = AF_UNSPEC;            // AF_INET or AF_INET6
    std::array<uint8_t, 16> bytes{};  // network order; v4 uses first 4

    bool valid() const { return family == AF_INET || family == AF_INET6; }
    bool is_v4() const { return family == AF_INET; }
    bool is_v6() const { return family == AF_INET6; }

    static std::optional<IpAddr> parse(const std::string& s) {
        IpAddr a;
        if (inet_pton(AF_INET, s.c_str(), a.bytes.data()) == 1) {
            a.family = AF_INET;
            return a;
        }
        if (inet_pton(AF_INET6, s.c_str(), a.bytes.data()) == 1) {
            a.family = AF_INET6;
            return a;
        }
        return std::nullopt;
    }

    static IpAddr from_sockaddr(const sockaddr* sa) {
        IpAddr a;
        if (!sa) return a;
        if (sa->sa_family == AF_INET) {
            a.family = AF_INET;
            std::memcpy(a.bytes.data(), &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
        } else if (sa->sa_family == AF_INET6) {
            a.family = AF_INET6;
            std::memcpy(a.bytes.data(), &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, 16);
        }
        return a;
    }

    // Fill a sockaddr for this address with the given port. Returns length.
    socklen_t to_sockaddr(sockaddr_storage& ss, uint16_t port = 0) const {
        std::memset(&ss, 0, sizeof ss);
        if (family == AF_INET) {
            auto* s4 = reinterpret_cast<sockaddr_in*>(&ss);
            s4->sin_family = AF_INET;
            s4->sin_port = htons(port);
            std::memcpy(&s4->sin_addr, bytes.data(), 4);
            return sizeof(sockaddr_in);
        }
        if (family == AF_INET6) {
            auto* s6 = reinterpret_cast<sockaddr_in6*>(&ss);
            s6->sin6_family = AF_INET6;
            s6->sin6_port = htons(port);
            std::memcpy(&s6->sin6_addr, bytes.data(), 16);
            return sizeof(sockaddr_in6);
        }
        return 0;
    }

    std::string str() const {
        char buf[INET6_ADDRSTRLEN] = {0};
        if (!valid()) return {};
        inet_ntop(family, bytes.data(), buf, sizeof buf);
        return buf;
    }

    bool operator==(const IpAddr& o) const {
        if (family != o.family) return false;
        return std::memcmp(bytes.data(), o.bytes.data(), family == AF_INET ? 4 : 16) == 0;
    }
    bool operator!=(const IpAddr& o) const { return !(*this == o); }
    bool operator<(const IpAddr& o) const {
        if (family != o.family) return family < o.family;
        return std::memcmp(bytes.data(), o.bytes.data(), 16) < 0;
    }
};

}  // namespace tz
