"""Squeeze a large model into a few small integer trees, and write the file Rust reads."""

from __future__ import annotations

import struct
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestRegressor

from .features import SHIPPED_NAMES

MAX_CLASSES, MAX_TREES, MAX_DEPTH = 64, 24, 28  # keep equal to crates/core/src/model.rs
LEAF = 0xFFFF


class Student:
    """A forest whose leaves vote with a whole probability vector, copied from a teacher."""

    def __init__(
        self, trees: int = MAX_TREES, leaves: int = 6000, smallest: int = 3, seed: int = 0
    ):
        assert trees <= MAX_TREES
        self.model = RandomForestRegressor(
            trees, max_depth=MAX_DEPTH, max_leaf_nodes=leaves, max_features=0.3,
            min_samples_leaf=smallest, n_jobs=4, random_state=seed,
        )  # fmt: skip

    def fit(self, x: np.ndarray, soft: np.ndarray, weight=None) -> Student:
        self.k = soft.shape[1]
        self.model.fit(x, soft, sample_weight=weight)
        self._flatten()
        return self

    def _flatten(self) -> None:
        """Lay out all trees in one table with every root first."""
        trees = [e.tree_ for e in self.model.estimators_]
        nodes: list[list[int]] = [[0, 0, LEAF] for _ in trees]
        votes: list[np.ndarray] = []
        for t, tree in enumerate(trees):
            where = {0: t}
            for i in range(tree.node_count):  # sklearn stores parents before children
                at = where[i]
                if tree.children_left[i] < 0:
                    p = tree.value[i, :, 0]
                    row = np.zeros(MAX_CLASSES, np.uint8)
                    row[: self.k] = np.rint(p / p.sum() * 255)
                    nodes[at] = [0, len(votes), LEAF]
                    votes.append(row)
                    continue
                left = len(nodes)  # and the right child sits beside it
                nodes += [[0, 0, LEAF], [0, 0, LEAF]]
                where[tree.children_left[i]], where[tree.children_right[i]] = left, left + 1
                # Features are integers, so x <= 3.5 and x <= 3 are the same question.
                nodes[at] = [int(np.floor(tree.threshold[i])), left, int(tree.feature[i])]
        self.trees = len(trees)
        self.nodes = np.array(nodes, np.int64)
        self.votes = np.stack(votes)

    def totals(self, x: np.ndarray) -> np.ndarray:
        """Add up votes exactly as the Rust code does."""
        rows = np.arange(len(x))
        out = np.zeros((len(x), MAX_CLASSES), np.uint32)
        for t in range(self.trees):
            at = np.full(len(x), t)
            for _ in range(MAX_DEPTH):
                threshold, following, feature = self.nodes[at].T
                leaf = feature == LEAF
                value = x[rows, np.where(leaf, 0, feature)]
                at = np.where(leaf, at, following + (value > threshold))
            out += self.votes[self.nodes[at, 1]]
        return out

    def predict(self, x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Return (class, confidence in thousandths)."""
        total = self.totals(x)
        return total.argmax(1), total.max(1) * 1000 // np.maximum(total.sum(1), 1)

    def save(
        self,
        path: Path,
        classes: list[str],
        exits: list[tuple[int, int]],
        known: int,
        calibration: np.ndarray,
    ) -> None:
        """``calibration[i]`` is the chance, in thousandths, that a vote share of i% is right."""
        assert len(calibration) == 101
        assert self.nodes[:, 2].max() == LEAF
        assert self.nodes[self.nodes[:, 2] != LEAF, 2].max() < len(SHIPPED_NAMES)
        head = [self.trees, len(self.nodes), len(self.votes), len(classes), len(exits), known]
        with path.open("wb") as f:
            f.write(b"WTM2" + struct.pack("<6I", *head))
            for packets, confidence in exits:
                f.write(struct.pack("<2I", packets, confidence))
            f.write(np.asarray(calibration, "<u4").tobytes())
            for threshold, following, feature in self.nodes.tolist():
                f.write(struct.pack("<iII", threshold, following, feature))
            f.write(self.votes.tobytes())
            f.write("".join(c + "\n" for c in classes).encode())
