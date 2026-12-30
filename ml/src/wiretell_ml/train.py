"""Train and compare the app classifiers.

Every choice is made on the validation weeks. The test weeks are scored once, at the end.
Run it again after an interruption and it skips finished models and continues the unfinished one.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
import torch

from . import deep, keep
from .apps import KNOWN
from .audit import GAP_WEEKS, TEST_WEEKS, TRAIN_WEEKS, K, fit_lgbm
from .data import Flows, load
from .keep import RUNS
from .metrics import clustered_interval, macro_f1


def softmax(z: np.ndarray, t: float = 1.0) -> np.ndarray:
    z = z / t
    e = np.exp(z - z.max(1, keepdims=True))
    return e / e.sum(1, keepdims=True)


def subset(f: Flows, share: float, seed: int = 0) -> Flows:
    """Keep the same share of labels for every app."""
    rng = np.random.default_rng(seed)
    keep = [
        rng.permutation(np.flatnonzero(f.label == k))[: max(1, int((f.label == k).sum() * share))]
        for k in range(K)
    ]
    return f[np.concatenate(keep)]


def millis_per_flow(predict, one) -> float:
    """Median time to answer a single flow, which is what a live system pays."""
    times = []
    for _ in range(60):
        start = time.perf_counter()
        predict(one)
        times.append(time.perf_counter() - start)
    return float(np.median(times) * 1000)


def network(kind: str, name: str, train: Flows, epochs: float, weights=None, seed: int = 0):
    torch.manual_seed(seed)
    model = {"cnn": deep.Cnn, "gru": deep.Gru, "transformer": deep.Encoder}[kind](K)
    if weights:
        model.load_state_dict(weights)
    lr = 1e-3 if kind == "transformer" else 2e-3
    return deep.fit(model, deep.tokens(train), train.label, name, epochs, lr, seed)


def run(results: Path, epochs: float = 6) -> None:
    keep.restore()
    train, val, test = (load(w, KNOWN) for w in (TRAIN_WEEKS, GAP_WEEKS, TEST_WEEKS))
    print(f"{len(train)} training, {len(val)} validation and {len(test)} test flows", flush=True)
    xv, xt, tv, tt = val.x(), test.x(), deep.tokens(val), deep.tokens(test)
    log = RUNS / "models.json"
    rows = json.loads(log.read_text()) if log.exists() else []
    done = {(r["model"], r["labels"]) for r in rows}

    def record(name, share, pv, pt, params, size_kb, ms, seconds):
        lo, hi = clustered_interval(test.label, pt.argmax(1), K, test.client)
        rows.append(
            {
                "model": name, "labels": share, "validation": macro_f1(val.label, pv.argmax(1), K),
                "test": macro_f1(test.label, pt.argmax(1), K), "low": lo, "high": hi,
                "parameters": params, "size_kb": size_kb, "ms_per_flow": ms,
                "train_seconds": seconds,
            }
        )  # fmt: skip

        # The row goes last: a model counts as finished only once everything else is stored.
        def write(path: Path) -> None:
            with path.open("wb") as f:
                np.savez(f, val=pv.astype("f4"), test=pt.astype("f4"))

        keep.store(f"{name}-{share}.npz", write)
        keep.store("models.json", lambda p: p.write_text(json.dumps(rows, indent=1)))
        keep.discard(f"{name}-{share}.checkpoint")
        r = rows[-1]
        print(f"{name} {share:.0%}: validation {r['validation']:.3f} test {r['test']:.3f} "
              f"[{lo:.3f}, {hi:.3f}] {ms:.2f} ms {seconds:.0f}s", flush=True)  # fmt: skip
        (results / "models.json").write_text(json.dumps(rows, indent=1))

    torch.manual_seed(0)
    if (RUNS / "pretrained.pt").exists():
        base = torch.load(RUNS / "pretrained.pt", weights_only=True)
    else:
        net, _ = deep.pretrain(deep.Encoder(K), deep.tokens(train), epochs / 2)
        base = {k: v.clone() for k, v in net.state_dict().items()}
        keep.store("pretrained.pt", lambda p: torch.save(base, p))
        keep.discard("pretrained.checkpoint")

    for share in (0.01, 0.1, 1.0):
        part = train if share == 1 else subset(train, share)
        # Small label budgets need more passes to see the same number of steps.
        passes = {0.01: 60, 0.1: 16, 1.0: epochs}[share]

        if ("LightGBM", share) not in done:
            start = time.time()
            leaf = {0.01: 5, 0.1: 15, 1.0: 40}[share]
            booster = fit_lgbm(
                part.x(), part.label, 200 if share == 1 else 100, min_data_in_leaf=leaf
            )
            took = time.time() - start
            one = xt[:1]
            text = booster.model_to_string()
            leaves = sum(t["num_leaves"] for t in booster.dump_model()["tree_info"])
            ms = millis_per_flow(lambda a, b=booster: b.predict(a, num_threads=1), one)
            pv, pt = booster.predict(xv), booster.predict(xt)
            record("LightGBM", share, pv, pt, leaves, len(text) / 1024, ms, took)
            if share == 1:
                keep.store("lightgbm.txt", booster.save_model)

        kinds = [("Transformer", "transformer", None), ("Transformer, pretrained", "transformer", base)]  # fmt: skip  # noqa: E501
        if share == 1:
            kinds = [("CNN", "cnn", None), ("GRU", "gru", None), *kinds]
        for name, kind, weights in kinds:
            if (name, share) in done:
                continue
            net, took = network(kind, f"{name}-{share}", part, passes, weights)
            n = sum(p.numel() for p in net.parameters())
            pv, pt = softmax(deep.logits(net, tv)), softmax(deep.logits(net, tt))
            ms = millis_per_flow(lambda a, m=net: deep.logits(m, a), tt[:1])
            if share == 1:
                keep.store(f"{name}.pt", lambda p, m=net: torch.save(m.state_dict(), p))
            record(name, share, pv, pt, n, n * 4 / 1024, ms, took)
