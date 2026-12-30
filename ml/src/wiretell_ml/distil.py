"""Squeeze a large model into a few small integer trees, and write the file Rust reads."""

from __future__ import annotations

import struct
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestRegressor

from .features import NAMES

MAX_CLASSES, MAX_TREES, MAX_DEPTH = 32, 24, 12  # keep equal to crates/core/src/model.rs
LEAF = 0xFFFF


class Student:
    """A forest whose leaves vote with a whole probability vector, copied from a teacher."""

    def __init__(self, trees: int = 16, depth: int = 12, leaves: int = 1500, seed: int = 0):
        assert trees <= MAX_TREES and depth <= MAX_DEPTH
        self.model = RandomForestRegressor(
            trees, max_depth=depth, max_leaf_nodes=leaves, max_features=0.4,
            min_samples_leaf=5, n_jobs=4, random_state=seed,
        )  # fmt: skip

    def fit(self, x: np.ndarray, soft: np.ndarray) -> Student:
        self.k = soft.shape[1]
        self.model.fit(x, soft)
        self._flatten()
        return self

    def _flatten(self) -> None:
        """Lay out all trees in one table with every root first."""
        trees = [e.tree_ for e in self.model.estimators_]
        nodes: list[list[int]] = [[0, LEAF, 0, 0] for _ in trees]
        votes: list[np.ndarray] = []
        for t, tree in enumerate(trees):
            where = {0: t}
            for i in range(tree.node_count):  # sklearn stores parents before children
                at = where[i]
                if tree.children_left[i] < 0:
                    p = tree.value[i, :, 0]
                    row = np.zeros(MAX_CLASSES, np.uint8)
                    row[: self.k] = np.rint(p / p.sum() * 255)
                    nodes[at] = [0, LEAF, len(votes), 0]
                    votes.append(row)
                    continue
                left, right = len(nodes), len(nodes) + 1
                nodes += [[0, LEAF, 0, 0], [0, LEAF, 0, 0]]
                where[tree.children_left[i]], where[tree.children_right[i]] = left, right
                # Features are integers, so x <= 3.5 and x <= 3 are the same question.
                nodes[at] = [int(np.floor(tree.threshold[i])), int(tree.feature[i]), left, right]
        self.trees = len(trees)
        self.nodes = np.array(nodes, np.int64)
        self.votes = np.stack(votes)
        assert len(self.nodes) <= 65_535 and len(self.votes) <= 65_535

    def totals(self, x: np.ndarray) -> np.ndarray:
        """Add up votes exactly as the Rust code does."""
        rows = np.arange(len(x))
        out = np.zeros((len(x), MAX_CLASSES), np.uint32)
        for t in range(self.trees):
            at = np.full(len(x), t)
            for _ in range(MAX_DEPTH):
                threshold, feature, left, right = self.nodes[at].T
                leaf = feature == LEAF
                value = x[rows, np.where(leaf, 0, feature)]
                at = np.where(leaf, at, np.where(value <= threshold, left, right))
            out += self.votes[self.nodes[at, 2]]
        return out

    def predict(self, x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Return (class, confidence in thousandths)."""
        total = self.totals(x)
        return total.argmax(1), total.max(1) * 1000 // np.maximum(total.sum(1), 1)

    def save(self, path: Path, classes: list[str], exits: list[tuple[int, int]], known: int):
        assert self.nodes[:, 1].max() == LEAF
        assert self.nodes[self.nodes[:, 1] != LEAF, 1].max() < len(NAMES)
        head = [self.trees, len(self.nodes), len(self.votes), len(classes), len(exits), known]
        with path.open("wb") as f:
            f.write(b"WTM1" + struct.pack("<6I", *head))
            for packets, confidence in exits:
                f.write(struct.pack("<2I", packets, confidence))
            for threshold, feature, left, right in self.nodes.tolist():
                f.write(struct.pack("<iHHI", threshold, feature, left, right))
            f.write(self.votes.tobytes())
            f.write("".join(c + "\n" for c in classes).encode())
