#!/usr/bin/env bash
# Build a 4-namespace test network (needs root / CAP_NET_ADMIN):
#
#   tz-client --- tz-r1 --- tz-r2 --- tz-server
#   10.10.1.2   .1   2.1   2.2  3.1   10.10.3.2
#   fd00:1::2  ...                    fd00:3::2
#
# Routers forward and answer with ICMP Time Exceeded, so a trace from the
# client shows 3 hops. ICMP rate limiting is off so tests are deterministic.
set -euo pipefail
cmd=${1:-up}
NS=(tz-client tz-r1 tz-r2 tz-server)

down() { for n in "${NS[@]}"; do ip netns del "$n" 2>/dev/null || true; done; }

if [[ $cmd == down ]]; then down; exit 0; fi
down
for n in "${NS[@]}"; do ip netns add "$n"; ip -n "$n" link set lo up; done

link() { # nsA ifA nsB ifB
  ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
  ip -n "$1" link set "$2" up; ip -n "$3" link set "$4" up
}
link tz-client c0 tz-r1 r1a
link tz-r1 r1b tz-r2 r2a
link tz-r2 r2b tz-server s0

addr() { ip -n "$1" addr add "$3" dev "$2"; }
# IPv6 is optional: some sandboxes run kernels without it.
HAVE_V6=1; [[ -e /proc/net/if_inet6 ]] || HAVE_V6=0
addr6() { [[ $HAVE_V6 == 1 ]] && ip -n "$1" -6 addr add "$3" dev "$2" nodad || true; }
route6() { [[ $HAVE_V6 == 1 ]] && ip -n "$1" -6 route add "${@:2}" || true; }
addr tz-client c0 10.10.1.2/24;  addr6 tz-client c0 fd00:1::2/64
addr tz-r1 r1a 10.10.1.1/24;     addr6 tz-r1 r1a fd00:1::1/64
addr tz-r1 r1b 10.10.2.1/24;     addr6 tz-r1 r1b fd00:2::1/64
addr tz-r2 r2a 10.10.2.2/24;     addr6 tz-r2 r2a fd00:2::2/64
addr tz-r2 r2b 10.10.3.1/24;     addr6 tz-r2 r2b fd00:3::1/64
addr tz-server s0 10.10.3.2/24;  addr6 tz-server s0 fd00:3::2/64

ip -n tz-client route add default via 10.10.1.1
route6 tz-client default via fd00:1::1
ip -n tz-r1 route add 10.10.3.0/24 via 10.10.2.2
route6 tz-r1 fd00:3::/64 via fd00:2::2
ip -n tz-r2 route add 10.10.1.0/24 via 10.10.2.1
route6 tz-r2 fd00:1::/64 via fd00:2::1
ip -n tz-server route add default via 10.10.3.1
route6 tz-server default via fd00:3::1

for n in "${NS[@]}"; do
  ip netns exec "$n" sysctl -qw net.ipv4.icmp_ratelimit=0
  [[ $HAVE_V6 == 1 ]] && ip netns exec "$n" sysctl -qw net.ipv6.icmp.ratelimit=0
done
for r in tz-r1 tz-r2; do
  ip netns exec "$r" sysctl -qw net.ipv4.ip_forward=1
  [[ $HAVE_V6 == 1 ]] && ip netns exec "$r" sysctl -qw net.ipv6.conf.all.forwarding=1
done
# Allow unprivileged ICMP sockets for every group, as on the Cardputer Zero.
ip netns exec tz-client sysctl -qw net.ipv4.ping_group_range="0 2147483647"
echo "netns test network up (ipv6=$HAVE_V6)"
