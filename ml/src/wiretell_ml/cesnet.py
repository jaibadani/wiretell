"""Build a compact weekly sample of CESNET-TLS-Year22 without downloading all 30 GB.

The archive on Zenodo supports range requests, so we read its index, pick one day per week and
stream only those members. Each day is reduced to at most ``cap`` flows per app. The number of
flows each app really had that day is kept in ``app_total`` so natural class weights can be
restored during evaluation.

Columns starting with ``leak_`` identify a client or server. They exist only for the leakage audit
and must never reach a model that claims an honest score.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import lzma
import re
import shutil
import tempfile
import time
from pathlib import Path

import polars as pl
from remotezip import RemoteZip

URL = "https://zenodo.org/api/records/10608607/files/CESNET-TLS-Year22.zip/content"
MEMBER = re.compile(r"WEEK-2022-(\d\d)/(\d{4}-\d\d-\d\d)/flows-\d+\.csv\.xz$")
N_PACKETS = 30
WEDNESDAY = 2

COLUMNS = [
    "SRC_IP", "DST_IP", "TLS_SNI", "APP", "CATEGORY",
    "DURATION", "BYTES", "BYTES_REV", "PACKETS", "PACKETS_REV", "PPI_LEN", "PPI",
]  # fmt: skip


def pick_days(names: list[str], weekday: int = WEDNESDAY) -> dict[int, str]:
    """Return {week: archive member}, preferring ``weekday`` and falling back to the nearest day."""
    weeks: dict[int, list[tuple[int, str]]] = {}
    for name in names:
        if m := MEMBER.search(name):
            day = dt.date.fromisoformat(m[2]).weekday()
            weeks.setdefault(int(m[1]), []).append((abs(day - weekday), name))
    return {week: min(days)[1] for week, days in sorted(weeks.items())}


def parse_ppi(col: pl.Expr) -> pl.Expr:
    """Parse the ``[[ipt], [dir], [size], [push]]`` text column into four list columns."""
    parts = col.str.strip_chars("[]").str.split("], [")
    fields = []
    for i, name in enumerate(["ipt", "dir", "size", "push"]):
        values = parts.list.get(i).str.split(", ").cast(pl.List(pl.Int32), strict=False)
        fields.append(values.alias(name))
    return pl.struct(fields)


def reduce_day(csv: Path, week: int, cap: int, seed: int) -> pl.DataFrame:
    """Sample at most ``cap`` flows per app, then parse packet sequences for the survivors only."""
    lazy = pl.scan_csv(csv, infer_schema=False).select(COLUMNS)
    sampled = (
        lazy.with_columns(
            app_total=pl.len().over("APP"),
            _rank=pl.int_range(pl.len()).shuffle(seed=seed).over("APP"),
        )
        .filter(pl.col("_rank") < cap)
        .collect()
    )
    return (
        sampled.with_columns(parse_ppi(pl.col("PPI")).alias("p"))
        .unnest("p")
        .select(
            week=pl.lit(week, pl.UInt8),
            app="APP",
            category="CATEGORY",
            app_total=pl.col("app_total").cast(pl.UInt32),
            duration_ms=(pl.col("DURATION").cast(pl.Float64) * 1000).cast(pl.UInt32),
            bytes_up=pl.col("BYTES").cast(pl.UInt64),
            bytes_down=pl.col("BYTES_REV").cast(pl.UInt64),
            packets_up=pl.col("PACKETS").cast(pl.UInt32),
            packets_down=pl.col("PACKETS_REV").cast(pl.UInt32),
            # Same cap as the Rust flow state.
            ipt=pl.col("ipt").list.eval(pl.element().clip(0, 65535)).cast(pl.List(pl.UInt16)),
            dir=pl.col("dir").cast(pl.List(pl.Int8)),
            size=pl.col("size").cast(pl.List(pl.UInt16)),
            leak_client=pl.col("SRC_IP").hash(seed=0),
            leak_server=pl.col("DST_IP").hash(seed=0),
            leak_sni=pl.col("TLS_SNI").hash(seed=0),
        )
    )


def fetch_week(week: int, member: str, out: Path, cap: int, tries: int = 4) -> str:
    target = out / f"week-{week:02d}.parquet"
    if target.exists():
        return f"week {week:02d}: cached"
    start = time.time()
    for attempt in range(tries):
        try:
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                csv = Path(tmp) / "day.csv"
                with (
                    RemoteZip(URL) as z,
                    z.open(member) as raw,
                    lzma.open(raw) as text,
                    csv.open("wb") as f,
                ):
                    shutil.copyfileobj(text, f, 1 << 20)
                df = reduce_day(csv, week, cap, seed=week)
                part = Path(tmp) / "part.parquet"
                df.write_parquet(part, compression="zstd")
                part.rename(target)
            return f"week {week:02d}: {df.height:,} flows in {time.time() - start:.0f}s"
        except Exception as e:  # network hiccups on long transfers are common, so retry
            if attempt == tries - 1:
                raise
            print(f"week {week:02d}: retrying after {type(e).__name__}: {e}", flush=True)
            time.sleep(5 * 2**attempt)
    raise AssertionError("unreachable")


def build(out: Path, cap: int = 600, workers: int = 6, weeks: set[int] | None = None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    with RemoteZip(URL) as z:
        days = pick_days(z.namelist())
    jobs = {w: m for w, m in days.items() if weeks is None or w in weeks}
    with cf.ThreadPoolExecutor(workers) as pool:
        for done in cf.as_completed(
            pool.submit(fetch_week, w, m, out, cap) for w, m in jobs.items()
        ):
            print(done.result(), flush=True)
