"""Turn a connection's first packets into numbers.

``features`` is what the shipped model uses and must stay identical to ``crates/core/src/flow.rs``.
It counts packets from the server's first answer, so a longer greeting from the client does not
shift everything else. ``positions`` simply lists the packets in order. The older experiments use it.
"""

from __future__ import annotations

import numpy as np

MAX_PACKETS = 30
TOTAL_NAMES = [
    "packets", "packets_up", "bytes_up", "bytes_down",
    "max_up", "max_down", "turns", "elapsed_ms",
]  # fmt: skip
NAMES = [  # of `positions`
    *(f"size_{i}" for i in range(1, MAX_PACKETS + 1)),
    *(f"gap_{i}" for i in range(1, MAX_PACKETS + 1)),
    *TOTAL_NAMES,
]


N_DOWN, N_UP, N_TURNS, N_GAPS = 14, 10, 10, 10
BINS = (50, 100, 200, 600, 1200)  # a packet falls in the first bin whose limit it stays under
SHIPPED_NAMES = [
    *(f"down_{i}" for i in range(1, N_DOWN + 1)),
    *(f"up_{i}" for i in range(1, N_UP + 1)),
    *(f"turn_{i}" for i in range(1, N_TURNS + 1)),
    *(f"gap_{i}" for i in range(1, N_GAPS + 1)),
    *(f"down_under_{b}" for b in BINS),
    *(f"up_under_{b}" for b in BINS),
    "hello_packets", "hello_bytes", "first_wait",
    *TOTAL_NAMES,
]  # fmt: skip


def _nth(mask: np.ndarray, value: np.ndarray, k: int) -> np.ndarray:
    """The first ``k`` marked values of every row, zero padded."""
    out = np.zeros((len(mask), k), np.int32)
    at = np.cumsum(mask, 1) - 1
    r, c = np.nonzero(mask & (at < k))
    out[r, at[r, c]] = value[r, c]
    return out


def features(
    signed: np.ndarray, gap: np.ndarray, length: np.ndarray, prefix: int = MAX_PACKETS
) -> np.ndarray:
    """Build the shipped model's features from the first ``prefix`` packets.

    ``down_i`` is the server's i-th packet and ``up_i`` the client's i-th after the server first
    answered. ``turn_i`` is all bytes, signed, that one side sent before the other spoke, which does
    not depend on how the network cuts messages into packets.
    """
    live = np.arange(MAX_PACKETS) < np.minimum(length, prefix)[:, None]
    s = np.where(live, signed, 0).astype(np.int32)
    g = np.where(live, gap, 0).astype(np.int32)
    size, down, up = np.abs(s), s < 0, s > 0
    answered = np.cumsum(down, 1) > 0
    hello, late = up & ~answered, up & answered

    begins = live.copy()
    begins[:, 1:] &= up[:, 1:] != up[:, :-1]
    turn = np.cumsum(begins, 1) - 1
    turns = np.zeros((len(s), N_TURNS), np.int32)
    r, c = np.nonzero(live & (turn < N_TURNS))
    np.add.at(turns, (r, turn[r, c]), s[r, c])

    edges = (0, *BINS)
    bins = [
        (side & (size >= low) & (size < high)).sum(1)
        for side in (down, late)
        for low, high in zip(edges, edges[1:], strict=False)
    ]
    first = np.where(down.any(1), g[np.arange(len(s)), down.argmax(1)], 0)
    totals = [
        live.sum(1), up.sum(1), np.where(up, s, 0).sum(1), np.where(down, size, 0).sum(1),
        np.where(up, s, 0).max(1), np.where(down, size, 0).max(1), begins[:, 1:].sum(1), g.sum(1),
    ]  # fmt: skip
    rest = [*bins, hello.sum(1), np.where(hello, s, 0).sum(1), first, *totals]
    return np.concatenate(
        [_nth(down, size, N_DOWN), _nth(late, s, N_UP), turns, g[:, :N_GAPS],
         np.stack(rest, 1).astype(np.int32)], axis=1,
    )  # fmt: skip


def positions(
    signed: np.ndarray, gap: np.ndarray, length: np.ndarray, prefix: int = MAX_PACKETS
) -> np.ndarray:
    """Sizes, gaps and totals of the first ``prefix`` packets.

    ``signed`` and ``gap`` are (flows, 30) and zero padded. Positive sizes go client to server.
    """
    live = np.arange(MAX_PACKETS) < np.minimum(length, prefix)[:, None]
    s = np.where(live, signed, 0).astype(np.int32)
    g = np.where(live, gap, 0).astype(np.int32)
    up, down = np.maximum(s, 0), np.maximum(-s, 0)
    turns = (live[:, 1:] & ((s[:, 1:] > 0) != (s[:, :-1] > 0))).sum(1)
    totals = np.stack(
        [live.sum(1), (up > 0).sum(1), up.sum(1), down.sum(1), up.max(1), down.max(1), turns,
         g.sum(1)], axis=1,
    )  # fmt: skip
    return np.concatenate([s, g, totals.astype(np.int32)], axis=1)
