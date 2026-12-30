# Running inside the kernel

Linux can run small verified programs, called eBPF, at chosen points in the kernel. Wiretell
attaches one to both directions of a network interface. It tracks every connection's first packets,
runs the model and reports one answer per connection, without copying packets to a normal program.

```
packet → tracking stage → (6th, 10th, 16th or 30th packet, or the connection closes) → model stage
              │                                                                           │
        table of 65,536 connections                                         ring buffer → agent
```

## Decisions

- **Whole numbers only.** eBPF has no floating point. Features are integers, split thresholds are
  integers, and leaves hold votes from 0 to 255.
- **One copy of the logic.** Parsing, features and the tree walk live in `crates/core`. The kernel
  program, the agent and the browser compile the same source, so they cannot drift apart.
- **Two programs joined by a tail call.** The kernel checks every possible path before it accepts a
  program and gives up after a million steps. Tracking and inference together went over that limit.
  Split in two, each is checked separately.
- **Running totals go through a map.** With the vote count held in registers, each of 64
  comparisons doubled the paths to check. The verifier does not follow values stored in a map, so
  the paths merge again and the count falls to tens of thousands.
- **Indexes are masked in a way the compiler cannot remove.** The verifier only allows a table write
  when it can see that the index is small. The compiler knew that it always was and dropped the check,
  so the index is read back through volatile memory first.
- **The agent handles silence.** eBPF runs only when a packet arrives, so it cannot notice that a
  connection went quiet. Every two seconds the agent collects those and answers them itself.
- **Blocking is optional and off.** `--block <app>` drops the rest of a connection once it has been
  named. Use it only on test networks: the packets before the decision have already passed.

## How it is tested

- `wiretell check` pushes recorded flows through the kernel's own test interface and compares every
  answer and confidence with Python and with the server program.
- `live --verify` recomputes each kernel answer outside the kernel and stops on any difference. The
  test suite runs it over a virtual cable with 150 connections, IPv4 and IPv6, TCP and UDP.
- A blocking test replays a real connection to a listener. It stops receiving when its app is
  blocked, and receives everything when another app is.

## Results

| Check | Result |
|---|---|
| Kernel, server and Python answers on 100,000 recorded flows | all identical |
| Classify one connection in the kernel | 4.8 µs |
| The same work in the server program | 7.7 µs |
| Track one packet | 0.18 µs |
| One TCP stream over a virtual cable | 15.0 Gbit/s without, 14.4 Gbit/s with (4% less) |
| Smallest UDP packets, as fast as possible | 0.20 Gbit/s without, 0.21 Gbit/s with (no measurable difference) |

The first four are from `wiretell check` and `wiretell bench` (median of three runs). The last two
are medians of ten runs each way from `scripts/throughput.sh`. The machine is a virtual one with
four CPU cores, and the UDP runs varied a lot (0.17 to 0.33 Gbit/s without Wiretell), so a cost of a few
percent there would not show. The UDP packets do not look like the start of a QUIC connection, so they are
looked up but not stored.

## Run it

```sh
make ebpf                                   # needs nightly Rust and bpf-linker
cargo build --release
sudo target/release/wiretell live eth0      # one JSON line per connection
```

`bpf-linker` is easiest to install from its
[releases page](https://github.com/aya-rs/bpf-linker/releases).

## Questions to expect

- *Why traffic control and not XDP?* XDP is faster but sees only incoming packets. Direction is one
  of the strongest signals, so the program needs both.
- *What if the table fills up?* The connection that has been quiet the longest is dropped, and its
  answer is lost.
- *Why not a neural network?* Trees need only comparisons and table lookups, and on this data they
  were also more accurate.
