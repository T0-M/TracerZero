#include "net/ipclass.hpp"

namespace tz {

namespace {
bool in4(const IpAddr& a, uint8_t b0, uint8_t b1, int prefix) {
    uint32_t ip = (uint32_t(a.bytes[0]) << 24) | (uint32_t(a.bytes[1]) << 16) |
                  (uint32_t(a.bytes[2]) << 8) | a.bytes[3];
    uint32_t net = (uint32_t(b0) << 24) | (uint32_t(b1) << 16);
    uint32_t mask = prefix == 0 ? 0 : ~uint32_t(0) << (32 - prefix);
    return (ip & mask) == (net & mask);
}
bool in4c(const IpAddr& a, uint8_t b0, uint8_t b1, uint8_t b2, int prefix) {
    uint32_t ip = (uint32_t(a.bytes[0]) << 24) | (uint32_t(a.bytes[1]) << 16) |
                  (uint32_t(a.bytes[2]) << 8) | a.bytes[3];
    uint32_t net = (uint32_t(b0) << 24) | (uint32_t(b1) << 16) | (uint32_t(b2) << 8);
    uint32_t mask = ~uint32_t(0) << (32 - prefix);
    return (ip & mask) == (net & mask);
}
}  // namespace

IpClass classify(const IpAddr& a) {
    if (a.is_v4()) {
        if (in4(a, 127, 0, 8)) return IpClass::Loopback;
        if (in4(a, 10, 0, 8) || in4(a, 172, 16, 12) || in4(a, 192, 168, 16)) return IpClass::Private;
        if (in4(a, 100, 64, 10)) return IpClass::Cgnat;
        if (in4(a, 169, 254, 16)) return IpClass::LinkLocal;
        if (in4(a, 224, 0, 4)) return IpClass::Multicast;
        if (in4(a, 0, 0, 8) || in4(a, 240, 0, 4) || in4(a, 198, 18, 15) ||
            in4c(a, 192, 0, 2, 24) || in4c(a, 198, 51, 100, 24) || in4c(a, 203, 0, 113, 24) ||
            in4c(a, 192, 0, 0, 24))
            return IpClass::Reserved;
        return IpClass::Public;
    }
    if (a.is_v6()) {
        const auto& b = a.bytes;
        bool zero15 = true;
        for (int i = 0; i < 15; ++i) zero15 = zero15 && b[i] == 0;
        if (zero15 && b[15] == 1) return IpClass::Loopback;
        if (zero15 && b[15] == 0) return IpClass::Reserved;
        if ((b[0] & 0xFE) == 0xFC) return IpClass::Private;
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return IpClass::LinkLocal;
        if (b[0] == 0xFF) return IpClass::Multicast;
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return IpClass::Reserved;
        // IPv4-mapped ::ffff:a.b.c.d -> classify the v4 part
        bool mapped = true;
        for (int i = 0; i < 10; ++i) mapped = mapped && b[i] == 0;
        if (mapped && b[10] == 0xFF && b[11] == 0xFF) {
            IpAddr v4;
            v4.family = AF_INET;
            for (int i = 0; i < 4; ++i) v4.bytes[i] = b[12 + i];
            return classify(v4);
        }
        return IpClass::Public;
    }
    return IpClass::Reserved;
}

const char* to_string(IpClass c) {
    switch (c) {
        case IpClass::Public: return "public";
        case IpClass::Private: return "private";
        case IpClass::Cgnat: return "cgnat";
        case IpClass::Loopback: return "loopback";
        case IpClass::LinkLocal: return "link-local";
        case IpClass::Multicast: return "multicast";
        case IpClass::Reserved: return "reserved";
    }
    return "?";
}

}  // namespace tz
