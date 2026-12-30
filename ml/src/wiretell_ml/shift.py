"""How far traffic has moved from the data a model was trained on."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

BINS = 10


@dataclass
class Reference:
    """What the features looked like in the data a model was trained on."""

    edges: list[np.ndarray]
    share: list[np.ndarray]
    weight: np.ndarray  # how much the model relies on each feature

    @classmethod
    def of(cls, x: np.ndarray, booster) -> Reference:
        edges = [np.unique(np.quantile(c, np.linspace(0, 1, BINS + 1)[1:-1])) for c in x.T]
        gain = booster.feature_importance("gain")
        return cls(edges, [_share(c, e) for c, e in zip(x.T, edges, strict=True)],
                   gain / gain.sum())  # fmt: skip

    def shift(self, x: np.ndarray) -> np.ndarray:
        """Population stability index of every feature: 0 means nothing moved."""
        now = [_share(c, e) for c, e in zip(x.T, self.edges, strict=True)]
        return np.array(
            [((a - b) * np.log(a / b)).sum() for a, b in zip(now, self.share, strict=True)]
        )

    def score(self, x: np.ndarray) -> float:
        """Shift of the features the model relies on. Needs no labels."""
        return float(self.shift(x) @ self.weight)


def _share(column: np.ndarray, edges: np.ndarray) -> np.ndarray:
    count = np.bincount(np.searchsorted(edges, column, side="right"), minlength=len(edges) + 1)
    return (count + 0.5) / (len(column) + 0.5 * len(count))
