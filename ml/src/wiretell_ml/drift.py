"""Replay a year week by week and compare ways of keeping a model up to date.

Labels cost money, so a policy is judged on two things: how well it scores and how many weeks it
asked people to label. Every week is scored before any policy may learn from it.

Two alarms need no labels. The first compares the traffic itself with the training weeks. The second
watches how sure the model is on average, which should fall when it meets traffic it cannot place.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from .apps import KNOWN
from .audit import STABLE, K, fit_lgbm
from .data import Flows, load
from .features import NAMES
from .metrics import macro_f1
from .shift import Reference

START = range(0, 12)
REPLAY = range(12, 53)
PER_APP = 250  # flows per app and week
KEEP = 12  # labelled weeks a model learns from
FRESH = 5.0  # weight of the newest labelled week


@dataclass
class Policy:
    name: str
    every: int | None = None  # retrain on a schedule
    drift_limit: float | None = None  # retrain when the traffic has shifted more than this
    sure_limit: float | None = None  # retrain when the model is less sure than this
    labelled: list[int] = field(default_factory=lambda: list(START))
    asked: list[int] = field(default_factory=list)
    promoted: list[int] = field(default_factory=list)
    f1: list[float] = field(default_factory=list)
    drift: list[float] = field(default_factory=list)
    sure: list[float] = field(default_factory=list)

    def wants(self, week: int) -> bool:
        """Decide from this week's traffic, without its labels."""
        if self.every:
            return (week - REPLAY.start + 1) % self.every == 0
        if self.drift_limit is not None:
            return self.drift[-1] > self.drift_limit
        return self.sure_limit is not None and self.sure[-1] < self.sure_limit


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
        model = fit_lgbm(x, y, 60, np.concatenate(w), learning_rate=0.2, **STABLE)
        return model, Reference.of(x, model)

    def limits(self) -> tuple[float, float]:
        """The most drift and the least confidence to expect from ordinary weekly variation.

        Taken from the training weeks alone: each is judged by a model trained on the others.
        """
        drift, sure = [], []
        for week in START:
            model, ref = self.train([w for w in START if w != week], {})
            drift.append(ref.score(self.x[week]))
            sure.append(float(model.predict(self.x[week]).max(1).mean()))
        return (
            float(np.mean(drift) + 3 * np.std(drift)),
            float(np.mean(sure) - 3 * np.std(sure)),
        )

    def run(self, p: Policy) -> Policy:
        model, ref = self.first
        rng = np.random.default_rng(0)
        for week in REPLAY:
            f, x = self.weeks[week], self.x[week]
            chance = model.predict(x)
            p.f1.append(macro_f1(f.label, chance.argmax(1), K))
            p.drift.append(ref.score(x))
            p.sure.append(float(chance.max(1).mean()))
            if not p.wants(week):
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
    drift_limit, sure_limit = r.limits()
    print(f"limits: drift {drift_limit:.4f}, confidence {sure_limit:.4f}", flush=True)
    traffic = r.run(Policy("When the traffic shifts", drift_limit=drift_limit))
    doubt = r.run(Policy("When the model is less sure", sure_limit=sure_limit))
    spread = max(1, len(REPLAY) // max(1, len(doubt.asked)))
    policies = [
        r.run(Policy("Never")),
        traffic,
        doubt,
        r.run(Policy("As many as the confidence alarm, evenly spaced", every=spread)),
        r.run(Policy("Every 4 weeks", every=4)),
        r.run(Policy("Every week", every=1)),
    ]
    model, ref = r.first
    last = ref.shift(r.x[REPLAY[-1]])
    result = {
        "weeks": list(REPLAY), "drift_limit": drift_limit, "sure_limit": sure_limit,
        "labels_per_week": PER_APP * K,
        "policies": [
            {"name": p.name, "f1": p.f1, "drift": p.drift, "sure": p.sure, "asked": p.asked,
             "promoted": p.promoted}
            for p in policies
        ],
        "most_shifted": sorted(zip(NAMES, last.tolist(), ref.weight.tolist(), strict=True),
                               key=lambda t: -t[1] * t[2])[:10],
    }  # fmt: skip
    (out / "drift.json").write_text(json.dumps(result, indent=1))
