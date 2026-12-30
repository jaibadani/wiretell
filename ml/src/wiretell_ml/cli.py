"""Command line entry point: ``uv run wiretell-ml <command>``."""

from __future__ import annotations

import argparse
from pathlib import Path


def main() -> None:
    p = argparse.ArgumentParser(prog="wiretell-ml")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("cesnet", help="download and sample CESNET-TLS-Year22")
    c.add_argument("--out", type=Path, default=Path("../data/cesnet"))
    c.add_argument("--cap", type=int, default=600, help="flows kept per app per week")
    c.add_argument("--workers", type=int, default=6)
    c.add_argument("--weeks", type=lambda s: {int(x) for x in s.split(",")}, default=None)

    c = sub.add_parser("audit", help="measure how much careless test sets inflate the score")
    c.add_argument("--out", type=Path, default=Path("../results"))

    sub.add_parser("charts", help="draw the charts in docs/img from results")

    a = p.parse_args()
    if a.cmd == "cesnet":
        from .cesnet import build

        build(a.out, a.cap, a.workers, a.weeks)
    elif a.cmd == "audit":
        import json

        from .audit import run, single_features

        run(a.out)
        alone = single_features()
        (a.out / "single-features.json").write_text(json.dumps(alone, indent=1))
    elif a.cmd == "charts":
        from .charts import draw

        draw(Path("../results"), Path("../docs/img"))


if __name__ == "__main__":
    main()
