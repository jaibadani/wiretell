"""The data behind the shipped model: which connections it learns from, and what it is tested on.

Four kinds of traffic are kept apart in every report, because they are not equally hard: TLS as
recorded in 2022, the same with today's larger hellos simulated, QUIC as recorded in 2025, and that
with today's hellos simulated.
"""

from __future__ import annotations

from dataclasses import replace

import numpy as np

from .apps import OTHER, SHIPPED
from .data import Flows, join, load_quic, load_shipped
from .modern import modernise, modernise_quic, move
from .quic import TEST_DAYS, TRAIN_DAYS, VAL_DAYS

CLASSES = [*SHIPPED, OTHER]
K = len(CLASSES)
TRAIN_WEEKS, VAL_WEEKS, TEST_WEEKS = range(18, 44), range(44, 46), range(47, 53)

# Shared servers make apps of one company look alike, so a wrong app is often the right company.
COMPANIES = {
    "Google": ["youtube", "gmail", "doh", *(a for a in SHIPPED if a.startswith("google-"))],
    "Meta": ["instagram", "whatsapp", *(a for a in SHIPPED if a.startswith("facebook-"))],
    "Microsoft": ["bing", "office365", "outlook", "skype", "teams", "xbox-live", "linkedin",
                  "github", *(a for a in SHIPPED if a.startswith("microsoft-"))],
    "Apple": ["apple-icloud", "apple-itunes"],
}  # fmt: skip


def some_moved(f: Flows, seed: int) -> Flows:
    """Put half of the servers at another distance."""
    far = np.random.default_rng(seed).random(len(f)) < 0.5
    return join([f[~far], move(f[far], seed)])


def training(tls: int = 170, quic: int = 900) -> Flows:
    a = load_shipped(TRAIN_WEEKS, tls, 8)
    b = load_quic(TRAIN_DAYS, quic, 15)
    b = replace(b, week=b.week + 100)
    parts = [a, modernise(a, 1), modernise(a, 2), b, modernise_quic(b, 3)]
    return join([some_moved(p, 10 + i) for i, p in enumerate(parts)])


def groups(weeks, days, per_app: int, quic: int, held: bool = False) -> dict[str, Flows]:
    a = load_shipped(weeks, per_app, 15, held)
    b = load_quic(days, quic, 20, held)
    return {
        "TLS, 2022": a,
        "TLS, larger hellos": modernise(a, 90),
        "QUIC, 2025": b,
        "QUIC, larger hellos": modernise_quic(b, 91),
    }


def validation() -> dict[str, Flows]:
    return groups(VAL_WEEKS, VAL_DAYS, 150, 300)


def test(held: bool = False) -> dict[str, Flows]:
    return groups(TEST_WEEKS, TEST_DAYS, 200, 600, held)


def balance(label: np.ndarray) -> np.ndarray:
    """Weights that let rare apps count, and hold "other" to the size of five apps."""
    count = np.bincount(label, minlength=K).astype(float)
    typical = np.median(count[:-1])
    weight = np.clip(np.sqrt(typical / np.maximum(count, 1)), 0.6, 3)
    weight[-1] = min(1.0, 5 * typical / max(count[-1], 1))
    return weight[label]
