"""Packet-sequence features. Must stay identical to ``crates/core/src/flow.rs``."""

from __future__ import annotations

import numpy as np

MAX_PACKETS = 30
TOTAL_NAMES = [
    "packets", "packets_up", "bytes_up", "bytes_down",
    "max_up", "max_down", "turns", "elapsed_ms",
]  # fmt: skip
NAMES = [
    *(f"size_{i}" for i in range(1, MAX_PACKETS + 1)),
    *(f"gap_{i}" for i in range(1, MAX_PACKETS + 1)),
    *TOTAL_NAMES,
]


def features(
    signed: np.ndarray, gap: np.ndarray, length: np.ndarray, prefix: int = MAX_PACKETS
) -> np.ndarray:
    """Build the feature matrix from the first ``prefix`` packets.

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
