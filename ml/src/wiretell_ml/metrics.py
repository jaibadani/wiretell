"""Scores with honest error bars."""

from __future__ import annotations

import numpy as np


def confusion(y: np.ndarray, p: np.ndarray, k: int, w: np.ndarray | None = None) -> np.ndarray:
    return np.bincount(y * k + p, weights=w, minlength=k * k).reshape(k, k).astype(float)


def f1_per_class(c: np.ndarray) -> np.ndarray:
    denom = c.sum(0) + c.sum(1)
    return np.divide(2 * np.diag(c), denom, out=np.zeros(len(c)), where=denom > 0)


def macro_f1(y: np.ndarray, p: np.ndarray, k: int, w: np.ndarray | None = None) -> float:
    return float(f1_per_class(confusion(y, p, k, w)).mean())


def macro_f1_present(y: np.ndarray, p: np.ndarray, k: int, least: int = 30) -> float:
    """Macro F1 over the classes that have at least ``least`` flows in this test set."""
    return float(f1_per_class(confusion(y, p, k))[np.bincount(y, minlength=k) >= least].mean())


def clustered_interval(
    y: np.ndarray, p: np.ndarray, k: int, groups: np.ndarray, reps: int = 200, seed: int = 0
) -> tuple[float, float]:
    """95% bootstrap interval for macro F1, resampling whole clients.

    Flows from one client are alike, so treating them as independent would make the interval far
    too narrow.
    """
    rng = np.random.default_rng(seed)
    _, g = np.unique(groups, return_inverse=True)
    n = g.max() + 1
    scores = [macro_f1(y, p, k, rng.poisson(1.0, n)[g]) for _ in range(reps)]
    return float(np.quantile(scores, 0.025)), float(np.quantile(scores, 0.975))
