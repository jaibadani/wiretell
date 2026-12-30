"""Score the model on captures you made yourself, using the site names inside them as the truth."""

from __future__ import annotations

import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def tally(flows: list[dict]) -> dict[str, Counter]:
    """Answers per real app, for the connections whose site name belongs to an app on the list."""
    out: dict[str, Counter] = defaultdict(Counter)
    for f in flows:
        if f.get("truth"):
            out[f["truth"]][f["app"]] += 1
    return dict(out)


def run(path: Path) -> None:
    files = sorted(path.glob("*.pcap*")) if path.is_dir() else [path]
    if not files:
        raise SystemExit(f"no captures in {path}")
    tool = ["cargo", "run", "-q", "--release", "-p", "wiretell", "--", "classify"]
    flows = []
    for file in files:
        out = subprocess.run([*tool, file.resolve()], cwd=ROOT, check=True, stdout=subprocess.PIPE)
        flows += [json.loads(line) for line in out.stdout.splitlines()]
    apps = tally(flows)
    if not apps:
        raise SystemExit("none of the connections name a site that belongs to an app on the list")
    print(f"{'app':24s} {'flows':>6s} {'right':>6s} {'unknown':>8s}  most common wrong answer")
    for app, answers in sorted(apps.items(), key=lambda v: -v[1].total()):
        n = answers.total()
        wrong = Counter({a: c for a, c in answers.items() if a not in (app, None)}).most_common(1)
        print(f"{app:24s} {n:6d} {answers[app] / n:6.0%} {answers[None] / n:8.0%}  "
              f"{wrong[0][0] if wrong else ''}")  # fmt: skip
    total = sum(a.total() for a in apps.values())
    right = sum(answers[app] for app, answers in apps.items())
    print(f"\n{right} of {total} connections named correctly")
