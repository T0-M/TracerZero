#pragma once
#include <cstdint>
#include <optional>
#include <string>

#include "net/ipaddr.hpp"

namespace tz {

enum class Protocol { Icmp, Udp, Tcp };
const char* to_string(Protocol p);
std::optional<Protocol> parse_protocol(const std::string& s);
uint16_t default_port(Protocol p);  // 33434 for UDP, 443 for TCP, 0 for ICMP

// One probe = one unprivileged socket with its own TTL.
//
//  ICMP: SOCK_DGRAM/IPPROTO_ICMP "ping socket" (needs ping_group_range)
//  UDP : connected SOCK_DGRAM, reached when the target answers port-unreachable
//  TCP : non-blocking connect(), reached on SYN-ACK or RST
//
// In every mode IP_RECVERR / IPV6_RECVERR makes the kernel queue the ICMP
// Time Exceeded / Unreachable messages from routers on the socket's error
// queue, so no raw socket (and no root) is needed.
struct ProbeSpec {
    Protocol proto = Protocol::Icmp;
    IpAddr dest;
    uint16_t port = 0;      // UDP/TCP destination port
    int ttl = 1;
    uint16_t seq = 0;       // ICMP echo sequence
    IpAddr source;          // optional: bind to this address
    std::string device;     // optional: SO_BINDTODEVICE (best effort)
    size_t payload = 24;    // payload bytes for ICMP/UDP
};

struct ProbeReply {
    enum Kind { TimeExceeded, Reached, Unreachable, Error };
    Kind kind = Error;
    IpAddr from;
    double rtt_ms = -1;
    int icmp_type = -1;
    int icmp_code = -1;
    int err = 0;            // errno for Error
    std::string flag;       // traceroute-style annotation: !H !N !P !X !F rst
};

class ProbeSocket {
public:
    ProbeSocket() = default;
    ~ProbeSocket();
    ProbeSocket(const ProbeSocket&) = delete;
    ProbeSocket& operator=(const ProbeSocket&) = delete;
    ProbeSocket(ProbeSocket&& o) noexcept;
    ProbeSocket& operator=(ProbeSocket&& o) noexcept;

    // Create the socket and send the probe. On failure returns false and
    // sets error() (e.g. EACCES for ICMP when ping sockets are disabled).
    bool start(const ProbeSpec& spec);

    int fd() const { return fd_; }
    int error() const { return err_; }
    bool bound_to_device() const { return bound_dev_; }
    const ProbeSpec& spec() const { return spec_; }

    // Events wanted for epoll (EPOLLIN, plus EPOLLOUT for TCP connects).
    uint32_t epoll_events() const;

    // Call when epoll reports activity. Returns a reply when the probe has
    // a definitive answer.
    std::optional<ProbeReply> on_ready(uint32_t revents);

    // Milliseconds since the probe was sent (monotonic).
    double elapsed_ms() const;

    void close();

private:
    std::optional<ProbeReply> read_errqueue();
    std::optional<ProbeReply> read_echo();
    std::optional<ProbeReply> check_connect();
    double rtt_from(const struct timespec* kernel_ts) const;

    int fd_ = -1;
    int err_ = 0;
    bool bound_dev_ = false;
    ProbeSpec spec_;
    struct timespec sent_mono_ {};
    struct timespec sent_real_ {};
};

}  // namespace tz
