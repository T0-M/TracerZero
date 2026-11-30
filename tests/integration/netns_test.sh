#!/usr/bin/env bash
# End-to-end test: trace across two routers inside network namespaces, as an
# unprivileged user, with every protocol. Needs root (to build the netns
# topology) and iproute2. Usage: sudo tests/integration/netns_test.sh <cli>
set -euo pipefail
CLI=$(readlink -f "${1:?path to tracerzero-cli}")
HERE=$(cd "$(dirname "$0")" && pwd)
RUN_AS=${RUN_AS:-nobody}
uid=$(id -u "$RUN_AS"); gid=$(id -g "$RUN_AS")

# The unprivileged user may not be able to reach the build tree (e.g. a
# 0750 home directory on CI), so run a copy from a world-readable temp dir.
BIN_DIR=$(mktemp -d)
chmod 755 "$BIN_DIR"
install -m 755 "$CLI" "$BIN_DIR/tracerzero-cli"
CLI="$BIN_DIR/tracerzero-cli"

"$HERE/netns_setup.sh" up
trap '"$HERE/netns_setup.sh" down; rm -rf "$BIN_DIR"' EXIT

pass=0; fail=0
check() { # name, json, expected hop IPs...
  local name=$1 json=$2; shift 2
  if python3 - "$json" "$@" <<'EOF'
import json, sys
data = json.loads(sys.argv[1]); want = sys.argv[2:]
got = [h["ip"] for h in data["hops"]]
assert got == want, f"hops {got} != {want}"
assert data["hops"][-1]["destination"], "last hop not marked as destination"
assert all(h["received"] == h["sent"] for h in data["hops"]), "unexpected loss"
EOF
  then echo "[ ok ] $name"; pass=$((pass+1)); else echo "[FAIL] $name"; fail=$((fail+1)); fi
}

as_user() {
  ip netns exec tz-client setpriv --reuid="$uid" --regid="$gid" --clear-groups \
    env HOME=/tmp TZ_HOME=/tmp/tz-it-$$ "$CLI" "$@"
}

for proto in icmp udp tcp; do
  out=$(as_user --json -n -w 500 -P "$proto" 10.10.3.2)
  check "ipv4 $proto as $RUN_AS" "$out" 10.10.1.1 10.10.2.2 10.10.3.2
done
out=$(as_user --json -n -w 500 -i c0 10.10.3.2)
check "ipv4 bound to interface c0" "$out" 10.10.1.1 10.10.2.2 10.10.3.2
out=$(as_user --json -n -w 500 -c 3 10.10.3.2)
check "continuous mode, 3 cycles" "$out" 10.10.1.1 10.10.2.2 10.10.3.2

if [[ -e /proc/net/if_inet6 ]]; then
  for proto in icmp udp tcp; do
    out=$(as_user --json -n -w 500 -6 -P "$proto" fd00:3::2)
    check "ipv6 $proto as $RUN_AS" "$out" fd00:1::1 fd00:2::2 fd00:3::2
  done
else
  echo "[skip] ipv6 (kernel has no IPv6)"
fi

# No route beyond the first router: expect a !N annotation, not a hang.
out=$(as_user --json -n -w 500 -P udp -q 1 10.10.9.9)
if python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["hops"][-1]["flag"]=="!N"' "$out"; then
  echo "[ ok ] network unreachable reported"; pass=$((pass+1))
else echo "[FAIL] network unreachable reported"; fail=$((fail+1)); fi

echo; echo "$pass passed, $fail failed"
[[ $fail == 0 ]]
