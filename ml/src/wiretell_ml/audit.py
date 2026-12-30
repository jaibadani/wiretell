"""How much do careless test sets inflate the score?

The same model is trained on the same number of flows each time. Only the way the test set is
chosen, or the features it is allowed to see, changes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.neighbors import KNeighborsClassifier

from .apps import KNOWN
from .data import Flows, load
from .features import NAMES
from .metrics import clustered_interval, confusion, f1_per_class, macro_f1

K = len(KNOWN)
TRAIN_WEEKS = range(0, 12)
GAP_WEEKS = range(12, 14)  # used for validation elsewhere, and never tested on
TEST_WEEKS = range(14, 18)
FAR_WEEKS = range(44, 53)
N_TRAIN, N_TEST = 90_000, 30_000


# Multiclass boosting can blow up after dozens of good rounds: one leaf with almost no curvature
# gets a huge value and every later tree chases it. Capping each step prevents that.
STABLE = {"max_delta_step": 1.0, "min_sum_hessian_in_leaf": 0.1}


def fit_lgbm(
    x: np.ndarray, y: np.ndarray, rounds: int = 100, weight=None, valid=None, **extra
) -> lgb.Booster:
    """``valid`` is an optional ``(x, y)``. With it, training keeps only the best rounds."""
    params = {
        "objective": "multiclass", "num_class": K, "learning_rate": 0.15, "num_leaves": 63,
        "min_data_in_leaf": 40, "feature_fraction": 0.5, "bagging_fraction": 0.8,
        "bagging_freq": 1, "max_bin": 127, "verbose": -1, "seed": 0, "num_threads": 4,
    } | extra  # fmt: skip
    data = lgb.Dataset(x, y, weight=weight)
    if valid is None:
        return lgb.train(params, data, rounds)
    stop = lgb.early_stopping(20, verbose=False)
    return lgb.train(params, data, rounds, valid_sets=data.create_valid(*valid), callbacks=[stop])


def lgbm(x, y, xt) -> np.ndarray:
    return fit_lgbm(x, y).predict(xt).argmax(1)


def forest(x, y, xt) -> np.ndarray:
    model = RandomForestClassifier(200, min_samples_leaf=2, n_jobs=4, random_state=0)
    return model.fit(x, y).predict(xt)


def knn(x, y, xt) -> np.ndarray:
    """1-NN on sizes and log gaps, the simple baseline that is hard to beat when data leaks."""
    n = 30
    scale = lambda a: np.concatenate([a[:, :n] / 1500, np.log1p(a[:, n : 2 * n]) / 12], 1)  # noqa: E731
    return KNeighborsClassifier(1, n_jobs=4).fit(scale(x), y).predict(scale(xt))


def pick(rng: np.random.Generator, mask: np.ndarray, n: int) -> np.ndarray:
    idx = np.flatnonzero(mask)
    return rng.permutation(idx)[:n]


def splits(f: Flows, seed: int = 0) -> dict[str, tuple[np.ndarray, np.ndarray]]:
    """The first three stay within the training weeks. The last two test on later ones."""
    rng = np.random.default_rng(seed)
    early = np.isin(f.week, TRAIN_WEEKS)
    late = np.isin(f.week, TEST_WEEKS)
    out = {}

    order = rng.permutation(np.flatnonzero(early))
    train, test = order[:N_TRAIN], order[N_TRAIN : N_TRAIN + N_TEST]
    out["random"] = (train, test)

    seq = f.sequence_id()
    out["random, no duplicates"] = (train, test[~np.isin(seq[test], seq[train])])

    clients = np.unique(f.client[early])
    held = rng.permutation(clients)[: int(len(clients) * 0.25)]
    is_held = np.isin(f.client, held)
    out["new clients"] = (
        pick(rng, early & ~is_held, N_TRAIN),
        pick(rng, early & is_held, N_TEST),
    )
    train = pick(rng, early, N_TRAIN)
    out["later weeks"] = (train, pick(rng, late, N_TEST))
    out["end of year"] = (train, pick(rng, np.isin(f.week, FAR_WEEKS), N_TEST))
    return out


def run(out: Path) -> dict:
    f = load([*TRAIN_WEEKS, *TEST_WEEKS, *FAR_WEEKS], KNOWN)
    x = f.x()
    server = (f.server % (1 << 31)).astype(np.int64)[:, None]
    models: dict[str, Callable] = {"1-NN": knn, "Random forest": forest, "LightGBM": lgbm}
    result: dict = {"flows": len(f), "scores": [], "duplicates": {}}

    def score(split, name, model, features, tr, te):
        p = model(features[tr], f.label[tr], features[te])
        lo, hi = clustered_interval(f.label[te], p, K, f.client[te])
        row = {
            "split": split, "model": name, "macro_f1": macro_f1(f.label[te], p, K),
            "low": lo, "high": hi, "natural_accuracy": float(
                np.average(p == f.label[te], weights=f.weight[te])),
            "train": len(tr), "test": len(te),
        }  # fmt: skip
        result["scores"].append(row)
        print(f"{split:24s} {name:28s} {row['macro_f1']:.3f} [{lo:.3f}, {hi:.3f}]", flush=True)
        return p

    seq = f.sequence_id()
    for split, (tr, te) in splits(f).items():
        result["duplicates"][split] = float(np.isin(seq[te], seq[tr]).mean())
        for name, model in models.items():
            p = score(split, name, model, x, tr, te)
            if split == "later weeks" and name == "LightGBM":
                c = confusion(f.label[te], p, K)
                result["confusion"] = c.tolist()
                result["per_app_f1"] = dict(zip(KNOWN, f1_per_class(c), strict=True))
        if split in ("random", "later weeks", "end of year"):
            leaky = np.concatenate([x, server], 1)
            score(split, "LightGBM + server address", lgbm, leaky, tr, te)
            majority = np.bincount(f.label[tr]).argmax()
            score(split, "Majority app", lambda a, b, c, m=majority: np.full(len(c), m), x, tr, te)

    out.mkdir(parents=True, exist_ok=True)
    (out / "audit.json").write_text(json.dumps(result, indent=1))
    return result


def single_features(rounds: int = 30) -> list[tuple[str, float]]:
    """Score each feature alone. One that does well by itself deserves suspicion."""
    f = load([*TRAIN_WEEKS, *TEST_WEEKS], KNOWN, per_app=100)
    x, tr, te = f.x(), np.isin(f.week, TRAIN_WEEKS), np.isin(f.week, TEST_WEEKS)
    scores = []
    for i, name in enumerate(NAMES):
        one = x[:, [i]]
        m = fit_lgbm(one[tr], f.label[tr], rounds, feature_fraction=1.0, num_leaves=31)
        scores.append((name, macro_f1(f.label[te], m.predict(one[te]).argmax(1), K)))
    return sorted(scores, key=lambda s: -s[1])
