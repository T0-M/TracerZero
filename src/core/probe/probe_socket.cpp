#include "probe/probe_socket.hpp"

#include <errno.h>
#include <fcntl.h>
#include <linux/errqueue.h>
#include <netinet/icmp6.h>
#include <netinet/ip_icmp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace tz {

const char* to_string(Protocol p) {
    switch (p) {
        case Protocol::Icmp: return "icmp";
        case Protocol::Udp: return "udp";
        case Protocol::Tcp: return "tcp";
    }
    return "?";
}

std::optional<Protocol> parse_protocol(const std::string& s0) {
    std::string s = s0;
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    if (s == "icmp") return Protocol::Icmp;
    if (s == "udp") return Protocol::Udp;
    if (s == "tcp") return Protocol::Tcp;
    return std::nullopt;
}

uint16_t default_port(Protocol p) {
    switch (p) {
        case Protocol::Udp: return 33434;
        case Protocol::Tcp: return 443;
        default: return 0;
    }
}

namespace {
double ts_diff_ms(const timespec& a, const timespec& b) {
    return (a.tv_sec - b.tv_sec) * 1e3 + (a.tv_nsec - b.tv_nsec) / 1e6;
}

std::string flag_for_v4_unreach(int code) {
    switch (code) {
        case ICMP_NET_UNREACH: return "!N";
        case ICMP_HOST_UNREACH: return "!H";
        case ICMP_PROT_UNREACH: return "!P";
        case ICMP_FRAG_NEEDED: return "!F";
        case ICMP_NET_ANO:
        case ICMP_HOST_ANO:
        case ICMP_PKT_FILTERED: return "!X";
        default: return "!" + std::to_string(code);
    }
}

std::string flag_for_v6_unreach(int code) {
    switch (code) {
        case ICMP6_DST_UNREACH_NOROUTE: return "!N";
        case ICMP6_DST_UNREACH_ADMIN: return "!X";
        case ICMP6_DST_UNREACH_ADDR: return "!H";
        default: return "!" + std::to_string(code);
    }
}
}  // namespace

ProbeSocket::~ProbeSocket() { close(); }

ProbeSocket::ProbeSocket(ProbeSocket&& o) noexcept { *this = std::move(o); }

ProbeSocket& ProbeSocket::operator=(ProbeSocket&& o) noexcept {
    if (this != &o) {
        close();
        fd_ = o.fd_;
        err_ = o.err_;
        bound_dev_ = o.bound_dev_;
        spec_ = o.spec_;
        sent_mono_ = o.sent_mono_;
        sent_real_ = o.sent_real_;
        o.fd_ = -1;
    }
    return *this;
}

void ProbeSocket::close() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
}

uint32_t ProbeSocket::epoll_events() const {
    uint32_t ev = EPOLLIN | EPOLLERR;
    if (spec_.proto == Protocol::Tcp) ev |= EPOLLOUT;
    return ev;
}

double ProbeSocket::elapsed_ms() const {
    timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return ts_diff_ms(now, sent_mono_);
}

double ProbeSocket::rtt_from(const timespec* kernel_ts) const {
    // Prefer the kernel's receive timestamp (taken when the packet arrived,
    // not when we got scheduled). It is CLOCK_REALTIME, so compare with the
    // realtime send stamp; fall back to monotonic if it looks wrong.
    if (kernel_ts && kernel_ts->tv_sec) {
        double ms = ts_diff_ms(*kernel_ts, sent_real_);
        if (ms >= 0 && ms < 60000) return ms;
    }
    return elapsed_ms();
}

bool ProbeSocket::start(const ProbeSpec& spec) {
    close();
    spec_ = spec;
    err_ = 0;
    const int fam = spec.dest.family;
    const bool v6 = fam == AF_INET6;

    int type = SOCK_DGRAM, proto = 0;
    switch (spec.proto) {
        case Protocol::Icmp: proto = v6 ? int(IPPROTO_ICMPV6) : int(IPPROTO_ICMP); break;
        case Protocol::Udp: proto = IPPROTO_UDP; break;
        case Protocol::Tcp: type = SOCK_STREAM; proto = IPPROTO_TCP; break;
    }
    fd_ = ::socket(fam, type | SOCK_NONBLOCK | SOCK_CLOEXEC, proto);
    if (fd_ < 0) {
        err_ = errno;
        return false;
    }

    int one = 1, ttl = spec.ttl;
    bool ok = true;
    if (v6) {
        ok &= setsockopt(fd_, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl) == 0;
        ok &= setsockopt(fd_, IPPROTO_IPV6, IPV6_RECVERR, &one, sizeof one) == 0;
    } else {
        ok &= setsockopt(fd_, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) == 0;
        ok &= setsockopt(fd_, IPPROTO_IP, IP_RECVERR, &one, sizeof one) == 0;
    }
    if (!ok) {
        err_ = errno;
        close();
        return false;
    }
    setsockopt(fd_, SOL_SOCKET, SO_TIMESTAMPNS, &one, sizeof one);  // best effort

    if (!spec.device.empty()) {
        // Unprivileged SO_BINDTODEVICE is allowed on newer kernels; binding
        // to the interface's source address below is the portable fallback.
        bound_dev_ = setsockopt(fd_, SOL_SOCKET, SO_BINDTODEVICE, spec.device.c_str(),
                                socklen_t(spec.device.size())) == 0;
    }
    if (spec.source.valid()) {
        sockaddr_storage src{};
        socklen_t len = spec.source.to_sockaddr(src, 0);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&src), len) != 0) {
            err_ = errno;
            close();
            return false;
        }
    }

    sockaddr_storage dst{};
    socklen_t dlen = spec.dest.to_sockaddr(dst, spec.proto == Protocol::Icmp ? 0 : spec.port);

    clock_gettime(CLOCK_MONOTONIC, &sent_mono_);
    clock_gettime(CLOCK_REALTIME, &sent_real_);

    if (spec.proto == Protocol::Tcp) {
        if (::connect(fd_, reinterpret_cast<sockaddr*>(&dst), dlen) != 0 && errno != EINPROGRESS) {
            err_ = errno;
            close();
            return false;
        }
        return true;
    }

    if (::connect(fd_, reinterpret_cast<sockaddr*>(&dst), dlen) != 0) {
        err_ = errno;
        close();
        return false;
    }

    std::vector<uint8_t> pkt;
    if (spec.proto == Protocol::Icmp) {
        pkt.assign(8 + spec.payload, 0);
        pkt[0] = v6 ? ICMP6_ECHO_REQUEST : ICMP_ECHO;
        pkt[1] = 0;
        // id (bytes 4-5) is replaced by the kernel with the socket's ident;
        // checksum is computed by the kernel for ping sockets.
        pkt[6] = uint8_t(spec.seq >> 8);
        pkt[7] = uint8_t(spec.seq & 0xFF);
        for (size_t i = 8; i < pkt.size(); ++i) pkt[i] = uint8_t('T' + (i % 16));
    } else {
        pkt.assign(spec.payload, 0);
        for (size_t i = 0; i < pkt.size(); ++i) pkt[i] = uint8_t('Z' - (i % 16));
    }

    clock_gettime(CLOCK_MONOTONIC, &sent_mono_);
    clock_gettime(CLOCK_REALTIME, &sent_real_);
    if (::send(fd_, pkt.data(), pkt.size(), 0) < 0) {
        err_ = errno;
        close();
        return false;
    }
    return true;
}

std::optional<ProbeReply> ProbeSocket::on_ready(uint32_t revents) {
    if (fd_ < 0) return std::nullopt;
    // The error queue carries router replies; always drain it first.
    if (auto r = read_errqueue()) return r;
    if (spec_.proto == Protocol::Icmp && (revents & EPOLLIN)) return read_echo();
    if (spec_.proto == Protocol::Tcp && (revents & (EPOLLOUT | EPOLLERR | EPOLLHUP)))
        return check_connect();
    if (spec_.proto == Protocol::Udp && (revents & EPOLLIN)) {
        // Data back on a UDP probe port means the target answered: reached.
        char buf[64];
        while (::recv(fd_, buf, sizeof buf, 0) > 0) {
        }
        ProbeReply r;
        r.kind = ProbeReply::Reached;
        r.from = spec_.dest;
        r.rtt_ms = elapsed_ms();
        return r;
    }
    return std::nullopt;
}

std::optional<ProbeReply> ProbeSocket::read_errqueue() {
    alignas(cmsghdr) char ctrl[512];
    char data[512];
    sockaddr_storage name{};
    iovec iov{data, sizeof data};
    msghdr msg{};
    msg.msg_name = &name;
    msg.msg_namelen = sizeof name;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl;
    msg.msg_controllen = sizeof ctrl;

    if (::recvmsg(fd_, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) return std::nullopt;

    const sock_extended_err* ee = nullptr;
    const timespec* ts = nullptr;
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR) ||
            (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR))
            ee = reinterpret_cast<const sock_extended_err*>(CMSG_DATA(c));
        else if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS)
            ts = reinterpret_cast<const timespec*>(CMSG_DATA(c));
    }
    // Clear the pending socket error so it does not fire again.
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    getsockopt(fd_, SOL_SOCKET, SO_ERROR, &soerr, &sl);
    if (!ee) return std::nullopt;

    ProbeReply r;
    r.rtt_ms = rtt_from(ts);
    if (ee->ee_origin == SO_EE_ORIGIN_ICMP || ee->ee_origin == SO_EE_ORIGIN_ICMP6) {
        r.icmp_type = ee->ee_type;
        r.icmp_code = ee->ee_code;
        r.from = IpAddr::from_sockaddr(SO_EE_OFFENDER(ee));
        const bool v6 = ee->ee_origin == SO_EE_ORIGIN_ICMP6;
        if (!v6) {
            if (ee->ee_type == ICMP_TIME_EXCEEDED) {
                r.kind = ProbeReply::TimeExceeded;
            } else if (ee->ee_type == ICMP_DEST_UNREACH) {
                if (ee->ee_code == ICMP_PORT_UNREACH) {
                    // The target itself answered (normal end of a UDP trace).
                    r.kind = ProbeReply::Reached;
                } else {
                    r.kind = ProbeReply::Unreachable;
                    r.flag = flag_for_v4_unreach(ee->ee_code);
                }
            } else {
                r.kind = ProbeReply::Unreachable;
                r.flag = "!T" + std::to_string(ee->ee_type);
            }
        } else {
            if (ee->ee_type == ICMP6_TIME_EXCEEDED) {
                r.kind = ProbeReply::TimeExceeded;
            } else if (ee->ee_type == ICMP6_DST_UNREACH) {
                if (ee->ee_code == ICMP6_DST_UNREACH_NOPORT) {
                    r.kind = ProbeReply::Reached;
                } else {
                    r.kind = ProbeReply::Unreachable;
                    r.flag = flag_for_v6_unreach(ee->ee_code);
                }
            } else if (ee->ee_type == ICMP6_PACKET_TOO_BIG) {
                r.kind = ProbeReply::Unreachable;
                r.flag = "!F";
            } else {
                r.kind = ProbeReply::Unreachable;
                r.flag = "!T" + std::to_string(ee->ee_type);
            }
        }
        return r;
    }
    // Local error (e.g. EMSGSIZE, no route).
    r.kind = ProbeReply::Error;
    r.err = int(ee->ee_errno);
    return r;
}

std::optional<ProbeReply> ProbeSocket::read_echo() {
    alignas(cmsghdr) char ctrl[256];
    uint8_t data[512];
    sockaddr_storage name{};
    iovec iov{data, sizeof data};
    msghdr msg{};
    msg.msg_name = &name;
    msg.msg_namelen = sizeof name;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl;
    msg.msg_controllen = sizeof ctrl;

    for (;;) {
        ssize_t n = ::recvmsg(fd_, &msg, MSG_DONTWAIT);
        if (n < 8) return std::nullopt;
        const bool v6 = spec_.dest.is_v6();
        uint8_t want = v6 ? ICMP6_ECHO_REPLY : ICMP_ECHOREPLY;
        uint16_t seq = uint16_t(data[6] << 8 | data[7]);
        if (data[0] != want || seq != spec_.seq) {
            msg.msg_namelen = sizeof name;
            msg.msg_controllen = sizeof ctrl;
            continue;
        }
        const timespec* ts = nullptr;
        for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c))
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS)
                ts = reinterpret_cast<const timespec*>(CMSG_DATA(c));
        ProbeReply r;
        r.kind = ProbeReply::Reached;
        r.from = IpAddr::from_sockaddr(reinterpret_cast<sockaddr*>(&name));
        if (!r.from.valid()) r.from = spec_.dest;
        r.rtt_ms = rtt_from(ts);
        r.icmp_type = data[0];
        r.icmp_code = data[1];
        return r;
    }
}

std::optional<ProbeReply> ProbeSocket::check_connect() {
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    if (getsockopt(fd_, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0) soerr = errno;
    ProbeReply r;
    r.rtt_ms = elapsed_ms();
    r.from = spec_.dest;
    if (soerr == 0) {
        // EPOLLOUT without error: the SYN-ACK came back.
        r.kind = ProbeReply::Reached;
        return r;
    }
    if (soerr == ECONNREFUSED) {
        r.kind = ProbeReply::Reached;  // RST from the target still proves reachability
        r.flag = "rst";
        return r;
    }
    if (soerr == EINPROGRESS || soerr == EAGAIN) return std::nullopt;
    r.kind = ProbeReply::Error;
    r.err = soerr;
    return r;
}

}  // namespace tz
