"""Draw the README charts from the JSON files in ``results``."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

INK, SOFT, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
        "axes.edgecolor": AXIS, "axes.labelcolor": SOFT, "axes.titlelocation": "left",
        "axes.titlesize": 12, "axes.titleweight": "bold", "axes.titlepad": 14,
        "axes.spines.top": False, "axes.spines.right": False, "axes.axisbelow": True,
        "xtick.color": SOFT, "ytick.color": SOFT, "grid.color": GRID,
        "legend.frameon": False, "svg.hashsalt": "wiretell", "savefig.dpi": 160,
    }
)  # fmt: skip


def save(fig, out: Path, name: str) -> None:
    fig.savefig(out / f"{name}.png", bbox_inches="tight", facecolor="white")
    plt.close(fig)


SPLIT_LABELS = {
    "random": "Random split",
    "random, no duplicates": "Random, exact copies removed",
    "new clients": "Clients never seen in training",
    "later weeks": "Later weeks",
    "end of year": "Eight months later",
}


def audit(results: Path, out: Path) -> None:
    rows = json.loads((results / "audit.json").read_text())["scores"]
    fig, ax = plt.subplots(figsize=(8, 3.9))
    series = [
        ("LightGBM", BLUE, "o"),
        ("LightGBM + server address", ORANGE, "D"),
        ("1-NN", AQUA, "s"),
    ]
    order = list(SPLIT_LABELS)
    for model, color, marker in series:
        for r in rows:
            if r["model"] != model:
                continue
            y = -order.index(r["split"])
            ax.plot([r["low"], r["high"]], [y, y], color=color, lw=2, alpha=0.45, zorder=2)
            first = r["split"] == "random"
            ax.plot(r["macro_f1"], y, marker, color=color, ms=8, mec="white", mew=1.5,
                    label=model if first else None, zorder=3)  # fmt: skip
            if model == "LightGBM":
                ax.annotate(f"{r['macro_f1']:.2f}", (r["macro_f1"], y), (0, 8),
                            textcoords="offset points", ha="center", fontsize=9)  # fmt: skip
    ax.set_yticks([-i for i in range(len(order))], [SPLIT_LABELS[s] for s in order], color=INK)
    ax.set_xlabel("Macro F1 across 30 apps (bars show 95% intervals)")
    ax.set_xlim(right=1.0)
    ax.set_ylim(-len(order) + 0.5, 0.6)
    ax.grid(axis="x")
    ax.tick_params(length=0)
    ax.set_title("The same model looks worse the more honest the test")
    ax.legend(loc="upper center", bbox_to_anchor=(0.4, -0.16), ncols=3)
    save(fig, out, "leakage-audit")


def drift(results: Path, out: Path) -> None:
    data = json.loads((results / "drift.json").read_text())
    policies = {p["name"]: p for p in data["policies"]}
    fig, ax = plt.subplots(figsize=(8, 3.9))
    shown = [
        ("Every 4 weeks", "Retrained every 4 weeks", BLUE),
        ("When the model is less sure", "Retrained when less sure", AQUA),
        ("Never", "Never retrained", ORANGE),
    ]
    for name, label, color in shown:
        p = policies[name]
        ax.plot(data["weeks"], p["f1"], color=color, lw=2, label=label)
        at = [data["weeks"].index(w) for w in p["promoted"]]
        ax.plot([data["weeks"][i] for i in at], [p["f1"][i] for i in at], "o", color=color, ms=7,
                mec="white", mew=1.5)  # fmt: skip
    ax.set_xlabel("Week of 2022 (dots show retraining)")
    ax.set_ylabel("Macro F1")
    ax.set_ylim(0.6, 1)
    ax.grid(axis="y")
    ax.tick_params(length=0)
    ax.set_title("A model that is never retrained goes stale")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncols=3)
    save(fig, out, "drift")


CHARTS = {"audit.json": audit, "drift.json": drift}


def draw(results: Path, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for source, chart in CHARTS.items():
        if (results / source).exists():
            chart(results, out)
