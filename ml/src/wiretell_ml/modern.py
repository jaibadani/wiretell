"""Make 2022 connections look like today's.

Two things changed for TLS over TCP since the training data was recorded. Browsers now offer a
post-quantum key (X25519MLKEM768), which adds 1,220 bytes to the first message from the client and
1,088 to the server's answer when the server supports it. And packets are cut to other sizes on
other networks. Distance to the server also differs from place to place.

These are simulations. They follow the message sizes in the standard, not recorded traffic.
"""

from __future__ import annotations

from dataclasses import replace

import numpy as np

from .data import Flows
from .features import MAX_PACKETS

CLIENT_KEY = 1_220  # 1,216 bytes of key and a 4 byte header
SERVER_KEY = 1_088  # 1,120 bytes instead of 32
# Largest TCP payload on common paths: Ethernet, IPv6, mobile, tunnels and some large sites.
SEGMENTS = np.array([1460, 1452, 1448, 1440, 1428, 1424, 1412, 1400, 1388, 1380, 1360, 1332, 1208])


def _cut(total: int, most: int) -> list[int]:
    return [most] * (total // most) + ([total % most] if total % most else [])


def _one(sizes: list[int], gaps: list[int], most: int, client: int, server: int):
    """Rebuild one connection with larger hellos and packets of at most ``most`` bytes."""
    full = max(max(sizes), -min(sizes), 1200)
    out: list[int] = []
    wait: list[int] = []
    i, greeted = 0, False
    while i < len(sizes) and len(out) < MAX_PACKETS:
        up, total, first = sizes[i] > 0, abs(sizes[i]), gaps[i]
        # A full packet followed by another in the same direction belongs to the same message.
        while abs(sizes[i]) >= full - 60 and i + 1 < len(sizes) and (sizes[i + 1] > 0) == up:
            if gaps[i + 1] > 2:
                break
            i += 1
            total += abs(sizes[i])
        if i == 0 or (up and not out):
            total += client
        elif not up and not greeted:
            total, greeted = total + server, True
        parts = _cut(total, most)
        out += parts if up else [-p for p in parts]
        wait += [first] + [0] * (len(parts) - 1)
        i += 1
    return out[:MAX_PACKETS], wait[:MAX_PACKETS]


def modernise(f: Flows, seed: int = 0) -> Flows:
    """Give every flow today's larger hellos. Only use this on TLS over TCP."""
    rng = np.random.default_rng(seed)
    signed, gap, length = np.zeros_like(f.signed), np.zeros_like(f.gap), np.zeros_like(f.length)
    most = rng.choice(SEGMENTS, len(f)).tolist()
    # Hellos also vary by the fake extensions browsers add to keep servers flexible.
    client = (CLIENT_KEY + rng.integers(-100, 260, len(f))).tolist()
    server = np.where(rng.random(len(f)) < 0.6, SERVER_KEY, 0).tolist()
    for i, n in enumerate(f.length.tolist()):
        s, g = _one(f.signed[i, :n].tolist(), f.gap[i, :n].tolist(), most[i], client[i], server[i])
        signed[i, : len(s)], gap[i, : len(s)], length[i] = s, g, len(s)
    return replace(f, signed=signed, gap=gap, length=length)


def move(f: Flows, seed: int = 0, farthest: float = 60.0) -> Flows:
    """Place the server at another distance, by lengthening every wait for an answer."""
    rng = np.random.default_rng(seed)
    extra = rng.exponential(farthest / 2, len(f)).clip(0, 4 * farthest)[:, None]
    live = np.arange(1, MAX_PACKETS) < f.length[:, None]
    answer = live & (f.signed[:, 1:] < 0) & (f.signed[:, :-1] > 0)
    gap = f.gap.astype(np.int64)
    gap[:, 1:] += (answer * extra).astype(np.int64)
    return replace(f, gap=np.minimum(gap, 65535).astype(np.uint16))


def modernise_quic(f: Flows, seed: int = 0) -> Flows:
    """The same for QUIC, where the larger hello no longer fits in one packet.

    The start of the connection is rebuilt the way recent browsers send it: two or three full
    packets, often a small one and some early data, answered by one or two short acknowledgements.
    """
    rng = np.random.default_rng(seed)
    signed, gap, length = np.zeros_like(f.signed), np.zeros_like(f.gap), np.zeros_like(f.length)
    pick = rng.random((len(f), 5))
    full = rng.choice([1200, 1230, 1250, 1252, 1357], len(f)).tolist()
    for i, n in enumerate(f.length.tolist()):
        s, g = f.signed[i, :n].tolist(), f.gap[i, :n].tolist()
        first = next((j for j, v in enumerate(s) if v < 0), n)
        if first in (0, n):  # the start is missing or nothing came back, so leave it alone
            signed[i, :n], gap[i, :n], length[i] = s, g, n
            continue
        old, p = s[0], full[i]
        start = [p] * (2 + (pick[i, 0] < 0.4))
        if pick[i, 1] < 0.8:
            start.append(77 + int(pick[i, 2] * 6))
        if pick[i, 2] < 0.6:
            start.append(300 + int(pick[i, 3] * (p - 300)))
        acks = [-40 - int(pick[i, 0] * 4)] * int(pick[i, 4] * 3)
        rest = [p if v == old else -p if v == -old else v for v in s[first:]]
        out = (start + acks + rest)[:MAX_PACKETS]
        wait = [0] * len(start) + g[first : first + 1] + [0] * len(acks) + g[first + 1 :]
        signed[i, : len(out)], gap[i, : len(out)] = out, wait[: len(out)]
        length[i] = len(out)
    return replace(f, signed=signed, gap=gap, length=length)
