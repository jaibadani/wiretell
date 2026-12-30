"""Build the model that ships: a teacher, a kernel-sized student, and rules for when to answer.

Everything here is tuned on the validation weeks. The test weeks are only used for the report.
Run it again after an interruption and it goes on from the last saved state.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.isotonic import IsotonicRegression

from . import keep, ship
from .apps import HELD_OUT, SHIPPED
from .audit import STABLE
from .data import Flows, join, load
from .distil import Student
from .features import MAX_PACKETS, SHIPPED_NAMES
from .keep import RUNS
from .metrics import confusion, f1_per_class, macro_f1_present
from .shift import Reference
from .ship import CLASSES, COMPANIES, K, balance
from .synth import SynthFlow, render, write_pcap

EXITS = (6, 10, 16)
ROUNDS = 240
STUDENT_FLOWS = 420_000
LIVE_WINDOW = 1_000


def with_prefixes(f: Flows, seed: int = 0, share: float = 0.35) -> np.ndarray:
    """Features of every flow, some of them cut to an early exit so early answers are practised."""
    rng = np.random.default_rng(seed)
    x = f.shipped()
    cut = np.where(rng.random(len(f)) < share, rng.choice(EXITS, len(f)), 0)
    for p in EXITS:
        x[cut == p] = f[cut == p].shipped(p)
    return x


def teach(x: np.ndarray, y: np.ndarray) -> lgb.Booster:
    """Train the large model. Its state is saved every minute and picked up on the next start."""
    params = {
        "objective": "multiclass", "num_class": K, "learning_rate": 0.12, "num_leaves": 63,
        "min_data_in_leaf": 40, "feature_fraction": 0.4, "bagging_fraction": 0.5,
        "bagging_freq": 1, "max_bin": 127, "verbose": -1, "seed": 0, "num_threads": 4, **STABLE,
    }  # fmt: skip
    state = RUNS / "teacher-v2.checkpoint"
    before = lgb.Booster(model_file=str(state)) if state.exists() else None
    done = before.current_iteration() if before else 0
    saved = time.time()

    def save(env) -> None:
        nonlocal saved
        if time.time() - saved > 60:
            keep.store(state.name, env.model.save_model)
            saved = time.time()
            print(f"round {env.iteration + 1} of {ROUNDS}", flush=True)

    data = lgb.Dataset(x, y, weight=balance(y), free_raw_data=False)
    return lgb.train(params, data, ROUNDS - done, init_model=before, callbacks=[save])


def calibration_error(p: np.ndarray, right: np.ndarray, bins: int = 15) -> float:
    """Average gap between how sure the model says it is and how often it is right."""
    at = np.minimum((p * bins).astype(int), bins - 1)
    return float(sum(
        abs(p[at == b].mean() - right[at == b].mean()) * (at == b).mean()
        for b in range(bins) if (at == b).any()
    ))  # fmt: skip


class Decider:
    """The student with its early exits, answering exactly as the Rust code does."""

    def __init__(self, student: Student):
        self.student = student
        self.exits: list[tuple[int, int]] = []

    def every_exit(self, f: Flows) -> list[tuple[int, np.ndarray, np.ndarray]]:
        return [(p, *self.student.predict(f.shipped(p))) for p in (*EXITS, MAX_PACKETS)]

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
    tests = ship.test()
    known = join([f[f.label < K - 1] for f in tests.values()])
    quic = np.concatenate(
        [np.full((f.label < K - 1).sum(), name.startswith("QUIC")) for name, f in tests.items()]
    )
    # Equal chances for every app and kind of traffic.
    chance = 1.0 / np.bincount(known.label, minlength=K)[known.label]
    picked = rng.choice(len(known), 4000, replace=False, p=chance / chance.sum())
    known, quic = known[picked], quic[picked]
    other = load(ship.TEST_WEEKS, HELD_OUT, per_app=60)
    flows, truth = [], {}
    for f, names, count, udp in (
        (known, SHIPPED, 48, quic),
        (other, HELD_OUT, 12, np.zeros(len(other), bool)),
    ):
        # Longer silences would split a connection in two when it is read back.
        usable = (f.gap.max(1) < 60_000) & (f.gap.sum(1, dtype=np.int64) < 280_000)
        for i in rng.permutation(np.flatnonzero(usable))[:count]:
            n = len(flows)
            packets = [
                (int(f.gap[i, j]) * 1000, bool(f.signed[i, j] > 0), abs(int(f.signed[i, j])))
                for j in range(f.length[i])
            ]
            client = (bytes([10, 0, 0, 2 + n % 9]), 50_000 + n)
            flows.append(SynthFlow(client, (bytes([192, 0, 2, 1 + n]), 443), 17 if udp[i] else 6,
                                   1_650_000_000_000_000 + int(rng.integers(0, 90_000_000)),
                                   packets))  # fmt: skip
            truth[f"10.0.0.{2 + n % 9}:{50_000 + n}"] = names[f.label[i]]
    write_pcap(folder / "sample.pcap", render(flows), keep=96)
    (folder / "sample.json").write_text(json.dumps(truth, indent=1))


def score(d: Decider, tests: dict[str, Flows]) -> dict:
    """Judge final answers. "Other" counts as an answer like any app."""
    out = {}
    company = np.arange(K)
    for i, apps in enumerate(COMPANIES.values()):
        company[[CLASSES.index(a) for a in apps]] = K + i
    for name, f in tests.items():
        label, _, used = d.decide(f)
        known = f.label < K - 1
        out[name] = {
            "flows": len(f), "macro_f1": macro_f1_present(f.label, label, K),
            "right": float((label == f.label)[known].mean()),
            "right_company": float((company[label] == company[f.label])[known].mean()),
            "packets": float(used.mean()),
        }  # fmt: skip
        print(name, out[name], flush=True)
    return out


def run(results: Path, models: Path) -> None:
    val, tests, held = ship.validation(), ship.test(), ship.test(held=True)
    allval, alltest, odd = (join(list(g.values())) for g in (val, tests, held))
    out: dict = {"apps": len(SHIPPED)}
    f1 = lambda f, p: macro_f1_present(f.label, p, K)  # noqa: E731

    keep.restore()
    train = ship.training()
    x, w = with_prefixes(train), balance(train.label)
    if (RUNS / "teacher-v2.txt").exists():  # delete it to train again
        teacher = lgb.Booster(model_file=str(RUNS / "teacher-v2.txt"))
    else:
        teacher = teach(x, train.label)
        xv = allval.shipped()
        by_round = {
            r: f1(allval, teacher.predict(xv, num_iteration=r).argmax(1))
            for r in range(60, ROUNDS + 1, 60)
        }
        print("validation by round", by_round, flush=True)
        best = max(by_round, key=by_round.get)
        keep.store("teacher-v2.txt", lambda p: teacher.save_model(p, num_iteration=best))
        keep.discard("teacher-v2.checkpoint")
        teacher = lgb.Booster(model_file=str(RUNS / "teacher-v2.txt"))
    out["teacher"] = {
        "validation": f1(allval, teacher.predict(allval.shipped()).argmax(1)),
        "test": f1(alltest, teacher.predict(alltest.shipped()).argmax(1)),
        "groups": {n: f1(f, teacher.predict(f.shipped()).argmax(1)) for n, f in tests.items()},
    }
    print("teacher", out["teacher"], flush=True)

    some = np.random.default_rng(1).permutation(len(x))[:STUDENT_FLOWS]
    if (RUNS / "soft-v2.npy").exists():
        soft = np.load(RUNS / "soft-v2.npy").astype(np.float32)
    else:
        soft = teacher.predict(x[some]).astype(np.float32)

        def write(path: Path) -> None:
            with path.open("wb") as f:
                np.save(f, soft.astype(np.float16))

        keep.store("soft-v2.npy", write)

    # The file is also downloaded by a web page, so take the smallest student that is close to the
    # best one.
    tried = []
    for trees, leaves in [(24, 6000), (24, 12000)]:
        s = Student(trees, leaves).fit(x[some], soft, w[some])
        tried.append((f1(allval, s.predict(allval.shipped())[0]), trees, leaves, s))
        print(f"student {trees} trees, {leaves} leaves: validation {tried[-1][0]:.3f}", flush=True)
    out["students"] = [{"trees": a, "leaves": b, "validation": f} for f, a, b, _ in tried]
    top = max(f for f, *_ in tried)
    best = next(t for t in tried if t[0] >= top - 0.01)
    out["chosen_student"] = {"trees": best[1], "leaves": best[2]}
    d = Decider(best[3])

    # How sure must the model be before it answers early? Sweep, then take the fastest setting
    # that loses at most half a point against waiting for all the packets.
    sv, st = d.every_exit(allval), d.every_exit(alltest)
    full = f1(allval, sv[-1][1])
    out["exits"] = []
    for sure in (0.7, 0.8, 0.85, 0.9, 0.925, 0.95, 0.97, 0.99, 1.01):
        d.tune(allval, sure, sv)
        (a, _, ua), (b, _, ub) = d.decide(allval, sv), d.decide(alltest, st)
        out["exits"].append(
            {"sure": sure, "validation": f1(allval, a), "test": f1(alltest, b),
             "packets_validation": float(ua.mean()), "packets": float(ub.mean())}
        )  # fmt: skip
    good = [e for e in out["exits"] if e["validation"] >= full - 0.005]
    chosen = min(good, key=lambda e: e["packets_validation"])
    out["chosen_exit"] = chosen
    d.tune(allval, chosen["sure"], sv)
    out["prefix_only"] = [{"packets": p, "test": f1(alltest, c)} for p, c, _ in st]

    label, share, _ = d.decide(allval, sv)
    app = label < K - 1  # the model may also answer "other", whatever its confidence
    curve = IsotonicRegression(out_of_bounds="clip").fit(share, label == allval.label)
    table = np.rint(curve.predict(np.arange(101) * 10) * 1000).astype(int)
    # Name an app only where such answers are more often right than wrong.
    enough = np.flatnonzero(np.interp(np.arange(1001), np.arange(101) * 10, table) >= 500)
    known = int(enough[0]) if len(enough) else 1001
    d.student.save(models / "apps.wtm", CLASSES, d.exits, known, table)

    out["student"] = {"groups": score(d, tests)}
    label, share, used = d.decide(alltest, st)
    sure = np.interp(share, np.arange(101) * 10, table) / 1000
    c = confusion(alltest.label, label, K)
    recall = np.diag(c) / np.maximum(c.sum(1), 1)
    app, real = (label < K - 1) & (share >= known), alltest.label < K - 1
    out["student"] |= {
        "test": f1(alltest, label), "packets": float(used.mean()),
        "calibration_error": [calibration_error(share / 1000, label == alltest.label),
                              calibration_error(sure, label == alltest.label)],
        "nodes": len(d.student.nodes), "size_kb": (models / "apps.wtm").stat().st_size / 1024,
        "exits": d.exits, "known": known,
        "named": float(app[real].mean()),
        "right_when_named": float((label == alltest.label)[real & app].mean()),
        "per_app": {a: {"f1": f, "recall": r} for a, f, r in
                    zip(CLASSES, f1_per_class(c).tolist(), recall.tolist(), strict=True)},
    }  # fmt: skip
    print({k: v for k, v in out["student"].items() if k != "per_app"}, flush=True)

    # Apps the model never saw, not even as "other".
    lo, so, _ = d.decide(odd)
    flagged = (lo == K - 1) | (so < known)
    tls = load(ship.TEST_WEEKS, HELD_OUT, per_app=200)  # labelled by app, for the table
    lt, st_, _ = d.decide(tls)
    per = (lt == K - 1) | (st_ < known)
    out["unknown"] = {
        "known_kept": out["student"]["named"], "unknown_flagged": float(flagged.mean()),
        "per_app": {a: float(per[tls.label == i].mean()) for i, a in enumerate(HELD_OUT)},
    }  # fmt: skip
    print(out["unknown"], flush=True)

    gain = teacher.feature_importance("gain")
    out["importance"] = sorted(
        zip(SHIPPED_NAMES, (gain / gain.sum()).tolist(), strict=True), key=lambda v: -v[1]
    )

    # The live drift monitor sees far fewer flows than a week holds, so its limit is set for that.
    rng = np.random.default_rng(0)
    ref = Reference.of(x, teacher)
    label, share, _ = d.decide(allval, sv)
    sure = np.interp(share, np.arange(101) * 10, table) / 1000
    picks = [rng.permutation(len(allval))[:LIVE_WINDOW] for _ in range(200)]
    draws = [ref.score(allval[i].shipped()) for i in picks]
    calm = [sure[i].mean() for i in picks]
    (models / "reference.json").write_text(json.dumps({
        "limit": float(np.mean(draws) + 3 * np.std(draws)),
        "confidence_limit": float(np.mean(calm) - 3 * np.std(calm)),
        "edges": [e.tolist() for e in ref.edges],
        "share": [s.round(6).tolist() for s in ref.share], "weight": ref.weight.tolist(),
    }))  # fmt: skip

    few = rng.permutation(len(alltest))[:100_000]
    c, s = d.student.predict(alltest[few].shipped())
    write_expected(RUNS / "test.flows", alltest[few], c, s)
    (results / "final.json").write_text(json.dumps(out, indent=1))
