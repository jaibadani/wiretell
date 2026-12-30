"""Replay a year week by week and compare ways of keeping a model up to date.

Labels cost money, so a policy is judged on two things: how well it scores and how many weeks it
asked people to label. Every week is scored before any policy may learn from it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from .apps import KNOWN
from .audit import K, fit_lgbm
from .data import Flows, load
from .features import NAMES
from .metrics import macro_f1

START = range(0, 12)
REPLAY = range(12, 53)
PER_APP = 250  # flows per app and week
KEEP = 12  # labelled weeks a model learns from
FRESH = 5.0  # weight of the newest labelled week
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


@dataclass
class Policy:
    name: str
    every: int | None = None  # retrain on a schedule
    limit: float | None = None  # retrain when the drift score passes this
    labelled: list[int] = field(default_factory=lambda: list(START))
    asked: list[int] = field(default_factory=list)
    promoted: list[int] = field(default_factory=list)
    f1: list[float] = field(default_factory=list)
    drift: list[float] = field(default_factory=list)

    def wants(self, week: int, drift: float) -> bool:
        if self.every:
            return (week - REPLAY.start + 1) % self.every == 0
        return self.limit is not None and drift > self.limit


class Replay:
    def __init__(self):
        self.weeks: dict[int, Flows] = {
            w: load([w], KNOWN, per_app=PER_APP) for w in [*START, *REPLAY]
        }
        self.x = {w: f.x() for w, f in self.weeks.items()}
        self.first = self.train(list(START), {})

    def train(self, weeks: list[int], held: dict[int, np.ndarray]):
        """Fit on labelled weeks, leaning on the newest. ``held`` marks rows to leave out."""
        x, y, w = [], [], []
        for week in weeks:
            keep = ~held.get(week, np.zeros(len(self.weeks[week]), bool))
            x.append(self.x[week][keep])
            y.append(self.weeks[week].label[keep])
            w.append(np.full(keep.sum(), FRESH if week == weeks[-1] and week in held else 1.0))
        x, y = np.concatenate(x), np.concatenate(y)
        model = fit_lgbm(x, y, 60, learning_rate=0.2, weight=np.concatenate(w))
        return model, Reference.of(x, model)

    def limit(self) -> float:
        """Largest drift score to expect from ordinary week-to-week variation.

        Taken from the training weeks alone: each is compared with the others.
        """
        model, _ = self.first
        scores = []
        for week in START:
            rest = np.concatenate([self.x[w] for w in START if w != week])
            scores.append(Reference.of(rest, model).score(self.x[week]))
        return float(np.mean(scores) + 3 * np.std(scores))

    def run(self, p: Policy) -> Policy:
        model, ref = self.first
        rng = np.random.default_rng(0)
        for week in REPLAY:
            f, x = self.weeks[week], self.x[week]
            p.f1.append(macro_f1(f.label, model.predict(x).argmax(1), K))
            p.drift.append(ref.score(x))
            if not p.wants(week, p.drift[-1]):
                continue
            p.asked.append(week)
            p.labelled.append(week)
            held = rng.random(len(f)) < 0.2
            new, new_ref = self.train(p.labelled[-KEEP:], {week: held})
            y = f.label[held]
            before = macro_f1(y, model.predict(x[held]).argmax(1), K)
            after = macro_f1(y, new.predict(x[held]).argmax(1), K)
            if after > before:  # otherwise the current model stays
                model, ref = new, new_ref
                p.promoted.append(week)
        print(f"{p.name}: mean F1 {np.mean(p.f1):.3f}, last {p.f1[-1]:.3f}, "
              f"{len(p.asked)} weeks labelled, {len(p.promoted)} promoted", flush=True)  # fmt: skip
        return p


def run(out: Path) -> None:
    r = Replay()
    limit = r.limit()
    print(f"drift limit {limit:.4f}", flush=True)
    drift = r.run(Policy("When drift is detected", limit=limit))
    n = max(1, len(drift.asked))
    policies = [
        r.run(Policy("Never")),
        drift,
        r.run(Policy("Same number, evenly spaced", every=max(1, len(REPLAY) // n))),
        r.run(Policy("Every 4 weeks", every=4)),
        r.run(Policy("Every week", every=1)),
    ]
    model, ref = r.first
    last = ref.shift(r.x[REPLAY[-1]])
    result = {
        "weeks": list(REPLAY), "limit": limit, "labels_per_week": PER_APP * K,
        "policies": [
            {"name": p.name, "f1": p.f1, "drift": p.drift, "asked": p.asked,
             "promoted": p.promoted}
            for p in policies
        ],
        "most_shifted": sorted(zip(NAMES, last.tolist(), ref.weight.tolist(), strict=True),
                               key=lambda t: -t[1] * t[2])[:10],
    }  # fmt: skip
    (out / "drift.json").write_text(json.dumps(result, indent=1))
