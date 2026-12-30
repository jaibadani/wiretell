#!/usr/bin/env bash
# Measure what the kernel program costs a busy link. Needs root, iperf3 and `make ebpf`.
#
# Two network namespaces are joined by a virtual cable and iperf3 runs between them, first with
# nothing attached, then with Wiretell watching both directions. Each setting is repeated, and the
# order alternates so that slow changes on the machine affect both alike.
set -euo pipefail
cd "$(dirname "$0")/.."
A=wt-bench-a B=wt-bench-b
rounds=${1:-5} seconds=${2:-5}
bin=target/release/wiretell

cleanup() {
  if [ -n "${server:-}" ]; then kill "$server" 2>/dev/null || true; fi
  ip netns del $A 2>/dev/null || true; ip netns del $B 2>/dev/null || true
}
trap cleanup EXIT
cleanup
ip netns add $A && ip netns add $B
ip link add wtb0 netns $A type veth peer name wtb1 netns $B
ip -n $A addr add 10.77.0.1/24 dev wtb0 && ip -n $B addr add 10.77.0.2/24 dev wtb1
ip -n $A link set wtb0 up && ip -n $B link set wtb1 up
ip netns exec $B iperf3 -s -p 443 >/dev/null &
server=$!
sleep 1

run() { # test name, iperf3 options
  local name=$1; shift
  for ((i = 0; i < rounds; i++)); do
    for mode in off on on off; do
      watcher=
      if [ $mode = on ]; then
        ip netns exec $B $bin live wtb1 --seconds $((seconds + 2)) >/dev/null 2>&1 &
        watcher=$!
        sleep 1
      fi
      ip netns exec $A iperf3 -c 10.77.0.2 -p 443 -t "$seconds" -J "$@" \
        | jq -c --arg test "$name" --arg mode $mode '{test: $test, mode: $mode,
            gbps: (.end.sum_received.bits_per_second / 1e9),
            pps: ((.end.sum.packets // 0) / .end.sum_sent.seconds),
            cpu: .end.cpu_utilization_percent.remote_total}'
      if [ -n "$watcher" ]; then wait "$watcher"; fi
    done
  done
}
run "one TCP stream"
run "small UDP packets" -u -b 0 -l 64
