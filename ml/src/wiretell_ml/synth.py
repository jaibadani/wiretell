"""Write synthetic captures with known answers, for tests and demos. Contains no real traffic."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


@dataclass
class SynthFlow:
    client: tuple[bytes, int]
    server: tuple[bytes, int]
    proto: int
    start_us: int
    # (gap in microseconds, client to server, payload bytes)
    packets: list[tuple[int, bool, int]] = field(default_factory=list)
    vlan: bool = False


def _frame(f: SynthFlow, up: bool, payload: int, flags: int) -> bytes:
    (src, sport), (dst, dport) = (f.client, f.server) if up else (f.server, f.client)
    if f.proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0)
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + payload, 0)
    # QUIC sets the first bit of the packets that open a connection.
    l4 += (b"\xc0" + bytes(payload))[:payload] if f.proto == 17 else bytes(payload)
    if len(src) == 4:
        ip = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0x4000, 64, f.proto, 0, src, dst
        )
        total = sum(struct.unpack("!10H", ip))
        total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        ip = ip[:10] + struct.pack("!H", ~total & 0xFFFF) + ip[12:]  # receivers check this
        kind = 0x0800
    else:
        ip = struct.pack("!IHBB16s16s", 6 << 28, len(l4), f.proto, 64, src, dst)
        kind = 0x86DD
    tag = struct.pack("!HH", 0x8100, 7) if f.vlan else b""
    frame = bytes(12) + tag + struct.pack("!H", kind) + ip + l4
    return frame.ljust(60, b"\0")  # Ethernet pads short frames


def render(flows: list[SynthFlow]) -> list[tuple[int, bytes]]:
    """Expand flows into timestamped frames, adding a TCP handshake and close."""
    out: list[tuple[int, bytes]] = []
    for f in flows:
        t = f.start_us
        if f.proto == 6:
            for up, flags in [(True, SYN), (False, SYN | ACK), (True, ACK)]:
                out.append((t, _frame(f, up, 0, flags)))
                t += 5_000
        for gap, up, payload in f.packets:
            t += gap
            out.append((t, _frame(f, up, payload, PSH | ACK)))
            if f.proto == 6:
                out.append((t + 100, _frame(f, not up, 0, ACK)))
        if f.proto == 6:
            for up in (True, False):
                t += 1_000
                out.append((t, _frame(f, up, 0, FIN | ACK)))
    return sorted(out, key=lambda x: x[0])


def write_pcap(path: Path, frames: list[tuple[int, bytes]], keep: int = 65535) -> None:
    """Write frames, storing at most ``keep`` bytes of each, as ``tcpdump -s`` does."""
    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, keep, 1))
        for us, frame in frames:
            stored = frame[:keep]
            f.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(stored), len(frame)))
            f.write(stored)


def write_pcapng(path: Path, frames: list[tuple[int, bytes]], nanos: bool = True) -> None:
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        size = struct.pack("<I", len(body) + 12)
        return struct.pack("<I", kind) + size + body + size

    with path.open("wb") as f:
        f.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        options = struct.pack("<HHB3xHH", 9, 1, 9, 0, 0) if nanos else b""
        f.write(block(1, struct.pack("<HHI", 1, 0, 65535) + options))
        for us, frame in frames:
            t = us * (1000 if nanos else 1)
            head = struct.pack("<IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(frame), len(frame))
            f.write(block(6, head + frame))


def random_flows(n: int, seed: int) -> list[SynthFlow]:
    rng = np.random.default_rng(seed)
    flows = []
    for i in range(n):
        v6 = rng.random() < 0.3
        client = (
            (b"\xfd" + bytes(13) + struct.pack("!H", i)) if v6 else bytes([10, 1, i >> 8, i & 255])
        )
        server = (b"\xfd\x01" + bytes(13) + b"\x01") if v6 else bytes([192, 0, 2, 1])
        packets = [
            (int(rng.exponential(20_000)), bool(rng.random() < 0.4), int(rng.integers(1, 1400)))
            for _ in range(int(rng.integers(1, 60)))
        ]
        packets[0] = (0, True, packets[0][2])  # the client always speaks first
        flows.append(
            SynthFlow(
                client=(client, 20_000 + i),
                server=(server, 443),
                proto=6 if rng.random() < 0.6 else 17,
                start_us=1_700_000_000_000_000 + int(rng.integers(0, 20_000_000)),
                packets=packets,
                vlan=bool(rng.random() < 0.2),
            )
        )
    return flows
