"""Keep long jobs from starting over when the machine disappears.

Finished models and mid-training checkpoints are written to ``data/runs``. Set ``WIRETELL_KEEP`` to
a folder that outlives the machine and every file is copied there too, then brought back on the next
start.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

RUNS = Path(__file__).resolve().parents[3] / "data" / "runs"


def _copy(src: Path, to: Path) -> None:
    """Copy so that a crash leaves the old file or the new one, never half of one."""
    to.parent.mkdir(parents=True, exist_ok=True)
    part = to.with_name(to.name + ".part")
    shutil.copyfile(src, part)
    part.replace(to)


def _outside() -> Path | None:
    folder = os.environ.get("WIRETELL_KEEP")
    return Path(folder) if folder else None


def store(name: str, write) -> None:
    """Call ``write(path)`` to make ``data/runs/name``, then copy the file to safety."""
    RUNS.mkdir(parents=True, exist_ok=True)
    part = RUNS / f"part-{name}"
    write(part)
    part.replace(RUNS / name)
    if outside := _outside():
        try:
            _copy(RUNS / name, outside / name)
        except OSError as e:  # a full or missing drive must not end hours of training
            print(f"could not copy {name} to {outside}: {e}", flush=True)


def discard(name: str) -> None:
    """Delete a checkpoint whose finished model has been stored."""
    for folder in filter(None, (RUNS, _outside())):
        (folder / name).unlink(missing_ok=True)


def restore() -> None:
    """Bring back anything the outside folder has and this machine lacks."""
    if outside := _outside():
        for f in outside.glob("*"):
            if f.is_file() and f.suffix != ".part" and not (RUNS / f.name).exists():
                _copy(f, RUNS / f.name)
