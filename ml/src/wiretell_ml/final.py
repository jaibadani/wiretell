"""Build the model that ships: a teacher, a kernel-sized student, and rules for when to answer.

Everything here is tuned on the validation weeks. The test weeks are only used for the report.
"""

from __future__ import annotations

import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import roc_auc_score

from . import keep
from .apps import KNOWN, UNKNOWN
from .audit import FAR_WEEKS, GAP_WEEKS, STABLE, TEST_WEEKS, TRAIN_WEEKS, K, fit_lgbm
from .data import Flows, load
from .distil import Student
from .features import MAX_PACKETS, NAMES
from .keep import RUNS
from .metrics import clustered_interval, confusion, f1_per_class, macro_f1
from .shift import Reference
from .synth import SynthFlow, render, write_pcap
from .train import softmax

EXITS = (3, 5, 10)
ACCEPT = 0.95  # share of known-app flows the unknown detector must let through
LIVE_WINDOW = 1_000


def with_prefixes(f: Flows, seed: int = 0) -> tuple[np.ndarray, np.ndarray]:
    """Every flow twice: whole, and cut to an early exit, so early answers are practised too."""
    rng = np.random.default_rng(seed)
    cut = rng.choice(EXITS, len(f))
    short = np.concatenate([f[cut == p].x(p) for p in EXITS])
    labels = np.concatenate([f.label[cut == p] for p in EXITS])
    return np.concatenate([f.x(), short]), np.concatenate([f.label, labels])


def calibration_error(p: np.ndarray, right: np.ndarray, bins: int = 15) -> float:
    """Average gap between how sure the model says it is and how often it is right."""
    at = np.minimum((p * bins).astype(int), bins - 1)
    return float(sum(
        abs(p[at == b].mean() - right[at == b].mean()) * (at == b).mean()
        for b in range(bins) if (at == b).any()
    ))  # fmt: skip


def best_temperature(p: np.ndarray, y: np.ndarray) -> float:
    z = np.log(np.clip(p, 1e-9, 1))
    options = np.geomspace(0.4, 3, 60)
    loss = [-np.log(softmax(z, t)[np.arange(len(y)), y] + 1e-12).mean() for t in options]
    return float(options[int(np.argmin(loss))])


class Decider:
    """The student with its early exits, answering exactly as the Rust code does."""

    def __init__(self, student: Student):
        self.student = student
        self.exits: list[tuple[int, int]] = []

    def every_exit(self, f: Flows) -> list[tuple[int, np.ndarray, np.ndarray]]:
        return [(p, *self.student.predict(f.x(p))) for p in (*EXITS, MAX_PACKETS)]

    def decide(self, f: Flows, stages=None):
        """Return (class, vote share, packets used) for whole flows."""
        stages = stages or self.every_exit(f)
        _, label, share = stages[-1]
        label, share, used = label.copy(), share.copy(), f.length.copy()
        waiting = np.ones(len(f), bool)
        for (packets, c, s), (_, needed) in zip(stages, self.exits, strict=False):
            go = waiting & (f.length >= packets) & (s >= needed)
            label[go], share[go], used[go] = c[go], s[go], packets
            waiting &= ~go
        return label, share, used

    def tune(self, f: Flows, sure: float, stages) -> None:
        """Answer early only where answers of that confidence are right with chance ``sure``."""
        self.exits = []
        for packets, c, s in stages[:-1]:
            fits = IsotonicRegression(out_of_bounds="clip").fit(s, c == f.label)
            grid = np.arange(1001)
            ok = np.flatnonzero(fits.predict(grid) >= sure)
            self.exits.append((packets, int(ok[0]) if len(ok) else 1001))


def write_expected(path: Path, f: Flows, label: np.ndarray, share: np.ndarray) -> None:
    """Flows and Python's answers, for ``wiretell check``."""
    tail = np.stack([f.length, label, share], 1).astype("<u2")
    np.concatenate([f.signed.view(np.uint16), f.gap, tail], 1).astype("<u2").tofile(path)


def sample_capture(folder: Path, seed: int = 0) -> None:
    """A small capture rebuilt from random test flows, with the right answers beside it.

    Only sizes and timing come from the dataset. Addresses are made up and payloads are zeros.
    """
    rng = np.random.default_rng(seed)
    known, other = load(TEST_WEEKS, KNOWN, per_app=60), load(TEST_WEEKS, UNKNOWN, per_app=60)
    flows, truth = [], {}
    for f, names, count in ((known, KNOWN, 48), (other, UNKNOWN, 12)):
        # Longer silences would split a connection in two when it is read back.
        usable = (f.gap.max(1) < 60_000) & (f.gap.sum(1, dtype=np.int64) < 280_000)
        for i in rng.permutation(np.flatnonzero(usable))[:count]:
            n = len(flows)
            packets = [
                (int(f.gap[i, j]) * 1000, bool(f.signed[i, j] > 0), abs(int(f.signed[i, j])))
                for j in range(f.length[i])
            ]
            client = (bytes([10, 0, 0, 2 + n % 9]), 50_000 + n)
            flows.append(SynthFlow(client, (bytes([192, 0, 2, 1 + n]), 443), 6,
                                   1_650_000_000_000_000 + int(rng.integers(0, 90_000_000)),
                                   packets))  # fmt: skip
            truth[f"10.0.0.{2 + n % 9}:{50_000 + n}"] = names[f.label[i]]
    write_pcap(folder / "sample.pcap", render(flows), keep=96)
    (folder / "sample.json").write_text(json.dumps(truth, indent=1))


def run(results: Path, models: Path) -> None:
    train, val = load(TRAIN_WEEKS, KNOWN), load(GAP_WEEKS, KNOWN)
    test, far = load(TEST_WEEKS, KNOWN), load(FAR_WEEKS, KNOWN, per_app=200)
    odd = load(TEST_WEEKS, UNKNOWN)
    out: dict = {}

    x, y = with_prefixes(train)
    keep.restore()
    if (RUNS / "teacher.txt").exists():  # delete it to train again
        teacher = lgb.Booster(model_file=str(RUNS / "teacher.txt"))
    else:
        teacher = fit_lgbm(x, y, 250, valid=(val.x(), val.label), **STABLE)
        keep.store("teacher.txt", teacher.save_model)
    soft = teacher.predict(x)
    pv, pt, po = (teacher.predict(f.x()) for f in (val, test, odd))
    t = best_temperature(pv, val.label)
    right = pt.argmax(1) == test.label
    calm = softmax(np.log(np.clip(pt, 1e-9, 1)), t)
    out["teacher"] = {
        "validation": macro_f1(val.label, pv.argmax(1), K),
        "test": macro_f1(test.label, pt.argmax(1), K), "temperature": t,
        "calibration_error": [calibration_error(pt.max(1), right),
                              calibration_error(calm.max(1), right)],
    }  # fmt: skip
    print("teacher", teacher.num_trees() // K, "rounds", out["teacher"], flush=True)
    if out["teacher"]["validation"] < 0.8:
        raise SystemExit("the teacher is worse than the plain model, so nothing was exported")

    # The file is also downloaded by a web page, so take the smallest student that is close to the
    # best one.
    shapes = [(24, 2000), (24, 4000), (24, 6000), (24, 8000)]
    tried = []
    for trees, leaves in shapes:
        s = Student(trees, leaves).fit(x, soft)
        f1 = macro_f1(val.label, s.predict(val.x())[0], K)
        tried.append((f1, trees, leaves, s))
        print(f"student {trees} trees, {leaves} leaves: validation {f1:.3f}", flush=True)
    out["students"] = [{"trees": a, "leaves": b, "validation": f} for f, a, b, _ in tried]
    top = max(f for f, *_ in tried)
    best = next(t for t in tried if t[0] >= top - 0.005)
    out["chosen_student"] = {"trees": best[1], "leaves": best[2]}
    d = Decider(best[3])

    # How sure must the model be before it answers early? Sweep, then take the fastest setting
    # that loses at most half a point against waiting for all the packets.
    sv, st = d.every_exit(val), d.every_exit(test)
    full = macro_f1(val.label, sv[-1][1], K)
    out["exits"] = []
    for sure in (0.8, 0.85, 0.9, 0.925, 0.95, 0.96, 0.97, 0.98, 0.99, 1.01):
        d.tune(val, sure, sv)
        (a, _, ua), (b, _, ub) = d.decide(val, sv), d.decide(test, st)
        out["exits"].append(
            {"sure": sure, "validation": macro_f1(val.label, a, K),
             "test": macro_f1(test.label, b, K), "packets_validation": float(ua.mean()),
             "packets": float(ub.mean()), "early": float((ub < test.length).mean())}
        )  # fmt: skip
    good = [e for e in out["exits"] if e["validation"] >= full - 0.005]
    chosen = min(good, key=lambda e: e["packets_validation"])
    out["chosen_exit"] = chosen
    d.tune(val, chosen["sure"], sv)
    out["prefix_only"] = [{"packets": p, "test": macro_f1(test.label, c, K)} for p, c, _ in st]

    label, share, _ = d.decide(val, sv)
    known = int(np.quantile(share, 1 - ACCEPT))
    curve = IsotonicRegression(out_of_bounds="clip").fit(share, label == val.label)
    table = np.rint(curve.predict(np.arange(101) * 10) * 1000).astype(int)
    d.student.save(models / "apps.wtm", KNOWN, d.exits, known, table)

    label, share, used = d.decide(test, st)
    sure = np.interp(share, np.arange(101) * 10, table) / 1000
    low, high = clustered_interval(test.label, label, K, test.client)
    c = confusion(test.label, label, K)
    recall = np.diag(c) / c.sum(1)
    lf, _, _ = d.decide(far)
    out["student"] = {
        "test": macro_f1(test.label, label, K), "low": low, "high": high,
        "end_of_year": macro_f1(far.label, lf, K), "packets": float(used.mean()),
        "accuracy_by_real_traffic": float(np.average(label == test.label, weights=test.weight)),
        "calibration_error": [calibration_error(share / 1000, label == test.label),
                              calibration_error(sure, label == test.label)],
        "nodes": len(d.student.nodes), "size_kb": (models / "apps.wtm").stat().st_size / 1024,
        "exits": d.exits, "known": known,
        "per_app": {a: {"f1": f, "recall": r} for a, f, r in
                    zip(KNOWN, f1_per_class(c).tolist(), recall.tolist(), strict=True)},
        "confusion": c.astype(int).tolist(),
    }  # fmt: skip
    print(
        {k: v for k, v in out["student"].items() if k not in ("per_app", "confusion")}, flush=True
    )

    # Apps the model never saw. A good detector is unsure about them.
    _, so, _ = d.decide(odd)
    entropy = lambda p: (p * np.log(p + 1e-12)).sum(1)  # noqa: E731
    y = np.r_[np.ones(len(test)), np.zeros(len(odd))]
    out["unknown"] = {
        "auc": {
            "teacher, top probability": roc_auc_score(y, np.r_[pt.max(1), po.max(1)]),
            "teacher, entropy": roc_auc_score(y, np.r_[entropy(pt), entropy(po)]),
            "student, vote share": roc_auc_score(y, np.r_[share, so]),
        },
        "known_kept": float((share >= known).mean()),
        "unknown_flagged": float((so < known).mean()),
        "per_app": {a: float((so[odd.label == i] < known).mean()) for i, a in enumerate(UNKNOWN)},
    }
    print(out["unknown"], flush=True)

    # Which features the teacher leans on, by mean absolute SHAP value.
    rng = np.random.default_rng(0)
    some = rng.permutation(len(test))[:400]
    contrib = teacher.predict(test[some].x(), pred_contrib=True)
    contrib = np.abs(contrib.reshape(len(some), K, -1)[:, :, :-1]).mean((0, 1))
    out["shap"] = sorted(zip(NAMES, contrib.tolist(), strict=True), key=lambda v: -v[1])

    # The live drift monitor sees far fewer flows than a week holds, so its limit is set for that.
    ref = Reference.of(train.x(), teacher)
    label, share, _ = d.decide(val, sv)
    sure = np.interp(share, np.arange(101) * 10, table) / 1000
    picks = [rng.permutation(len(val))[:LIVE_WINDOW] for _ in range(200)]
    draws = [ref.score(val[i].x()) for i in picks]
    calm = [sure[i].mean() for i in picks]
    (models / "reference.json").write_text(json.dumps({
        "limit": float(np.mean(draws) + 3 * np.std(draws)),
        "confidence_limit": float(np.mean(calm) - 3 * np.std(calm)),
        "edges": [e.tolist() for e in ref.edges],
        "share": [s.round(6).tolist() for s in ref.share], "weight": ref.weight.tolist(),
    }))  # fmt: skip

    both = [test, val]
    for name, part in zip(("test", "validation"), both, strict=True):
        c, s = d.student.predict(part.x())
        write_expected(RUNS / f"{name}.flows", part, c, s)
    (results / "final.json").write_text(json.dumps(out, indent=1))
