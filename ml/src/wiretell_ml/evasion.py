"""What would it cost an app to hide from the classifier?

Each defence changes the traffic the way a real sender could, then pays for it in extra bytes or
delay. The classifier is tested as is, and again after retraining on defended traffic, because a
real observer would adapt.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import numpy as np

from .apps import KNOWN
from .audit import STABLE, TEST_WEEKS, TRAIN_WEEKS, K, fit_lgbm
from .data import Flows, load
from .features import MAX_PACKETS
from .metrics import macro_f1

FULL = 1460  # payload of a full Ethernet-sized TCP packet


def pad(f: Flows, block: int) -> Flows:
    """Round every packet up to a multiple of ``block`` bytes, at most a full packet."""
    size = np.abs(f.signed.astype(np.int32))
    padded = np.maximum(size, np.minimum(-(-size // block) * block, FULL))
    return replace(f, signed=(np.sign(f.signed) * padded).astype(np.int16))


def delay(f: Flows, most: int, rng: np.random.Generator) -> Flows:
    """Hold every packet back for a random 0 to ``most`` ms."""
    live = np.arange(MAX_PACKETS) < f.length[:, None]
    extra = rng.integers(0, most + 1, f.gap.shape) * live
    extra[:, 0] = 0  # the first gap is always zero
    return replace(f, gap=np.minimum(f.gap.astype(np.int64) + extra, 65535).astype(np.uint16))


def dummies(f: Flows, share: float, rng: np.random.Generator) -> Flows:
    """Insert fake packets, sized like real ones, with probability ``share`` before each packet."""
    signed, gap, length = np.zeros_like(f.signed), np.zeros_like(f.gap), np.zeros_like(f.length)
    live = np.arange(MAX_PACKETS) < f.length[:, None]
    pool = f.signed[live]
    fake = (rng.random(f.signed.shape) < share) & live
    fake[:, 0] = False
    made = rng.choice(pool, f.signed.shape)
    split = rng.random(f.gap.shape)
    at = np.zeros(len(f), np.int64)
    rows = np.arange(len(f))
    for i in range(MAX_PACKETS):
        first = np.floor(f.gap[:, i] * split[:, i]).astype(np.uint16)
        for is_fake in (True, False):
            put = (fake[:, i] if is_fake else live[:, i]) & (at < MAX_PACKETS)
            r = rows[put]
            signed[r, at[put]] = (made if is_fake else f.signed)[put, i]
            whole = f.gap[put, i]
            left = np.where(fake[put, i], whole - first[put], whole)
            gap[r, at[put]] = first[put] if is_fake else left
            at[put] += 1
    length[:] = at
    return replace(f, signed=signed, gap=gap, length=length)


def bytes_of(f: Flows) -> float:
    return float(np.abs(f.signed.astype(np.int64)).sum())


def run(out: Path) -> None:
    train = load(TRAIN_WEEKS, KNOWN, per_app=200)
    test = load(TEST_WEEKS, KNOWN, per_app=200)
    base = fit_lgbm(train.x(), train.label, 80, **STABLE)
    rng = np.random.default_rng(0)
    options = [
        ("None", 0, lambda f: f),
        *[(f"Pad to {b} bytes", b, lambda f, b=b: pad(f, b)) for b in (128, 512, FULL)],
        *[(f"Delay up to {d} ms", d, lambda f, d=d: delay(f, d, rng)) for d in (10, 100)],
        *[(f"{s:.0%} fake packets", s, lambda f, s=s: dummies(f, s, rng)) for s in (0.1, 0.5)],
        ("Pad to 1460, 50% fake, 100 ms", 0,
         lambda f: delay(dummies(pad(f, FULL), 0.5, rng), 100, rng)),
    ]  # fmt: skip
    rows = []
    for name, level, change in options:
        after = change(test)
        fooled = macro_f1(test.label, base.predict(after.x()).argmax(1), K)
        if name == "None":
            adapted = fooled
        else:
            adapted = macro_f1(
                test.label,
                fit_lgbm(change(train).x(), train.label, 80, **STABLE).predict(after.x()).argmax(1),
                K,
            )
        extra = bytes_of(after) / bytes_of(test) - 1
        if "fake" in name:  # the window holds 30 packets, so count what was sent, not what fits
            sent = 0.5 if "50%" in name else level
            real = bytes_of(pad(test, FULL)) if "1460" in name else bytes_of(test)
            extra = real * (1 + sent) / bytes_of(test) - 1
        wait = {"Delay up to 10 ms": 5, "Delay up to 100 ms": 50}.get(name, 0)
        wait = 50 if "100 ms" in name else wait
        rows.append({"defence": name, "unprepared": fooled, "retrained": adapted,
                     "extra_bytes": extra, "delay_ms": wait})  # fmt: skip
        print(f"{name:32s} {fooled:.3f} {adapted:.3f} +{extra:.0%} {wait} ms", flush=True)
    (out / "evasion.json").write_text(json.dumps(rows, indent=1))
