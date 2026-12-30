import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def wiretell():
    """Run the Rust command line tool and return its JSON lines."""
    subprocess.run(["cargo", "build", "-q", "-p", "wiretell"], cwd=ROOT, check=True)

    def run(*args) -> list[dict]:
        out = subprocess.run(
            [ROOT / "target/debug/wiretell", *map(str, args)],
            capture_output=True, text=True, check=True,
        )  # fmt: skip
        return [json.loads(line) for line in out.stdout.splitlines()]

    return run
