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

    c = sub.add_parser("quic", help="download and sample CESNET-QUICEXT-25")
    c.add_argument("--out", type=Path, default=Path("../data/quic"))

    c = sub.add_parser("audit", help="measure how much careless test sets inflate the score")
    c.add_argument("--out", type=Path, default=Path("../results"))

    c = sub.add_parser("train", help="compare models on the same split")
    c.add_argument("--epochs", type=float, default=6)

    sub.add_parser("final", help="build and score the model that ships")
    c = sub.add_parser("sample", help="write the demo capture")
    c.add_argument("--out", type=Path, default=Path("../web/public"))
    c = sub.add_parser("own", help="score the model on captures you recorded")
    c.add_argument("path", type=Path, help="a capture or a folder of them")
    sub.add_parser("drift", help="replay the year under different retraining policies")
    sub.add_parser("evasion", help="measure what hiding from the classifier costs")
    sub.add_parser("attacks", help="test attack detection on CIC-IDS2017")
    sub.add_parser("charts", help="draw the charts in docs/img from results")

    a = p.parse_args()
    if a.cmd == "cesnet":
        from .cesnet import build

        build(a.out, a.cap, a.workers, a.weeks)
    elif a.cmd == "quic":
        from .quic import build

        build(a.out)
    elif a.cmd == "audit":
        import json

        from .audit import run, single_features

        run(a.out)
        alone = single_features()
        (a.out / "single-features.json").write_text(json.dumps(alone, indent=1))
    elif a.cmd == "train":
        from .train import run as train

        train(Path("../results"), a.epochs)
    elif a.cmd == "final":
        from .final import run as final

        final(Path("../results"), Path("../models"))
    elif a.cmd == "sample":
        from .final import sample_capture

        sample_capture(a.out)
    elif a.cmd == "own":
        from .own import run as own

        own(a.path)
    elif a.cmd in ("drift", "evasion", "attacks"):
        from importlib import import_module

        import_module(f".{a.cmd}", __package__).run(Path("../results"))
    elif a.cmd == "charts":
        from .charts import draw

        draw(Path("../results"), Path("../docs/img"))


if __name__ == "__main__":
    main()
