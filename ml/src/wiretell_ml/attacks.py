"""Attack detection on the corrected CIC-IDS2017 flows.

Three questions, from easy to hard: does the detector find attacks like those it was trained on,
does it find a family it never saw, and does one trained on normal traffic alone find any?
"""

from __future__ import annotations

import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import polars as pl
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score

DATA = Path(__file__).resolve().parents[3] / "data" / "cicids"
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]
# Identifiers say who and when, not what the traffic looks like. In this dataset one machine sends
# nearly every attack, so a model given addresses or times only learns to recognise that machine.
IDENTIFIERS = [
    "id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp",
    "Label", "Attempted Category",
]  # fmt: skip
FALSE_ALARMS = 0.001

FAMILY = {
    "FTP-Patator": "Password guessing", "SSH-Patator": "Password guessing",
    "DoS Hulk": "Denial of service", "DoS GoldenEye": "Denial of service",
    "DoS Slowloris": "Denial of service", "DoS Slowhttptest": "Denial of service",
    "Heartbleed": "Heartbleed", "Infiltration": "Infiltration",
    "Infiltration - Portscan": "Port scan", "Portscan": "Port scan",
    "Web Attack - Brute Force": "Web attack", "Web Attack - XSS": "Web attack",
    "Web Attack - SQL Injection": "Web attack", "DDoS": "Distributed DoS", "Botnet": "Botnet",
}  # fmt: skip


class Traffic:
    def __init__(self, root: Path = DATA, benign_per_day: int = 100_000, seed: int = 0):
        frames = []
        for d, day in enumerate(DAYS):
            df = pl.read_csv(root / f"{day}.csv", infer_schema_length=100_000).with_columns(
                day=pl.lit(d)
            )
            # "Attempted" flows carry no attack payload. The dataset's authors keep them apart
            # because they look like normal traffic, so they are neither trained nor tested on.
            df = df.filter(~pl.col("Label").str.ends_with("Attempted"))
            rank = pl.int_range(pl.len()).shuffle(seed=seed).over("Label")
            df = df.filter((pl.col("Label") != "BENIGN") | (rank < benign_per_day))
            frames.append(df)
        df = pl.concat(frames, how="vertical_relaxed")
        self.names = [c for c in df.columns if c not in [*IDENTIFIERS, "day"]]
        x = df.select(pl.col(self.names).cast(pl.Float32, strict=False)).to_numpy()
        self.x = np.nan_to_num(x, nan=-1, posinf=1e12, neginf=-1)
        self.label = df["Label"].to_numpy()
        self.family = np.array([FAMILY.get(v, "Normal") for v in self.label])
        self.attack = self.family != "Normal"
        self.day = df["day"].to_numpy()


def detector(x: np.ndarray, y: np.ndarray) -> lgb.Booster:
    params = {
        "objective": "binary", "learning_rate": 0.1, "num_leaves": 63, "min_data_in_leaf": 50,
        "feature_fraction": 0.6, "bagging_fraction": 0.8, "bagging_freq": 1, "max_bin": 127,
        "verbose": -1, "seed": 0, "num_threads": 4,
    }  # fmt: skip
    return lgb.train(params, lgb.Dataset(x, y), 100)


def measure(normal: np.ndarray, tuning: np.ndarray, attack: np.ndarray) -> dict:
    """Scores at an alarm level picked on ``tuning``, normal traffic from another day."""
    level = np.quantile(tuning, 1 - FALSE_ALARMS)
    y = np.r_[np.zeros(len(normal)), np.ones(len(attack))]
    s = np.r_[normal, attack]
    return {
        "found": float((attack > level).mean()),
        "false_alarms": float((normal > level).mean()),
        "auc": float(roc_auc_score(y, s)),
        "average_precision": float(average_precision_score(y, s)),
        "attacks": len(attack),
        "normal": len(normal),
    }


def run(out: Path) -> None:
    t = Traffic()
    rng = np.random.default_rng(0)
    rows = []

    def add(test: str, family: str, scores: dict) -> None:
        rows.append({"test": test, "family": family} | scores)
        print(f"{test:14s} {family:18s} found {scores['found']:.1%}, false alarms "
              f"{scores['false_alarms']:.3%}, AUC {scores['auc']:.3f}", flush=True)  # fmt: skip

    # 1. The usual careless setup: shuffle everything together.
    order = rng.permutation(len(t.x))
    a, b, c = np.split(order, [int(len(order) * 0.6), int(len(order) * 0.7)])
    model = detector(t.x[a], t.attack[a])
    p, q = model.predict(t.x[c]), model.predict(t.x[b])
    for family in sorted(set(FAMILY.values())):
        hit = t.family[c] == family
        if hit.sum() >= 5:
            add("shuffled", family, measure(p[~t.attack[c]], q[~t.attack[b]], p[hit]))

    # 2. One family at a time is unseen, together with every normal flow of its days.
    # 3. Normal traffic only, learned from Monday, which has no attacks.
    monday = np.flatnonzero((t.day == 0) & ~t.attack)
    learn, tune = np.split(rng.permutation(monday), [int(len(monday) * 0.8)])
    ranks = np.sort(t.x[learn], axis=0)
    scale = lambda x: np.stack(  # noqa: E731
        [np.searchsorted(ranks[:, i], x[:, i]) / len(ranks) for i in range(x.shape[1])], 1
    )
    lone = IsolationForest(n_estimators=300, max_samples=4096, n_jobs=4, random_state=0).fit(
        scale(t.x[learn])
    )
    odd = lambda x: -lone.score_samples(scale(x))  # noqa: E731
    tuned = odd(t.x[tune])
    for family in sorted(set(FAMILY.values())):
        hit = np.flatnonzero(t.family == family)
        days = np.unique(t.day[hit])
        normal = np.flatnonzero(np.isin(t.day, days) & ~t.attack)
        train = np.flatnonzero(~np.isin(t.day, days) | (t.attack & (t.family != family)))
        # Monday's held-out flows set the alarm level, so they cannot be trained on.
        train = np.setdiff1d(train, tune)
        model = detector(t.x[train], t.attack[train])
        add("unseen family", family,
            measure(model.predict(t.x[normal]), model.predict(t.x[tune]),
                    model.predict(t.x[hit])))  # fmt: skip
        add("normal only", family, measure(odd(t.x[normal]), tuned, odd(t.x[hit])))
    (out / "attacks.json").write_text(json.dumps(rows, indent=1))
