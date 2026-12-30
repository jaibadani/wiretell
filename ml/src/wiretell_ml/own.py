"""Score the model on captures you made yourself, named after the app you were using."""

from __future__ import annotations

import json
import subprocess
from collections import Counter
from pathlib import Path

from .apps import KNOWN

ROOT = Path(__file__).resolve().parents[3]
SMALLEST = 5  # packets. Shorter connections are mostly background checks


def run(folder: Path) -> None:
    files = sorted(f for f in folder.glob("*.pcap*") if f.stem.split(".")[0] in KNOWN)
    if not files:
        raise SystemExit(f"no captures in {folder} are named after a known app: {', '.join(KNOWN)}")
    tool = ["cargo", "run", "-q", "--release", "-p", "wiretell", "--", "classify"]
    print(f"{'app':20s} {'flows':>6s} {'right':>6s} {'unknown':>8s}  most common other answer")
    for file in files:
        app = file.stem.split(".")[0]
        out = subprocess.run([*tool, file.resolve()], cwd=ROOT, check=True, capture_output=True)
        flows = [json.loads(line) for line in out.stdout.splitlines()]
        answers = Counter(f["app"] for f in flows if len(f["size"]) >= SMALLEST)
        n = answers.total()
        if n == 0:
            print(f"{app:20s} no connections with {SMALLEST} or more packets")
            continue
        others = Counter({a: c for a, c in answers.items() if a not in (app, None)})
        most = others.most_common(1)
        print(f"{app:20s} {n:6d} {answers[app] / n:6.0%} {answers[None] / n:8.0%}  "
              f"{most[0][0] if most else ''}")  # fmt: skip
