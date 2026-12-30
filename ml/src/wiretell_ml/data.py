"""Load the weekly samples into arrays."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, fields
from pathlib import Path

import numpy as np
import polars as pl

from .features import MAX_PACKETS, features

DATA = Path(__file__).resolve().parents[3] / "data" / "cesnet"


@dataclass
class Flows:
    signed: np.ndarray  # (n, 30) int16, positive is client to server
    gap: np.ndarray  # (n, 30) uint16, milliseconds
    length: np.ndarray
    label: np.ndarray  # index into the app list that was requested
    week: np.ndarray
    weight: np.ndarray  # real flows represented by this sampled flow
    client: np.ndarray  # leak_: only for grouping and the audit
    server: np.ndarray  # leak_: only for the audit

    def __len__(self) -> int:
        return len(self.label)

    def __getitem__(self, idx) -> Flows:
        return Flows(**{f.name: getattr(self, f.name)[idx] for f in fields(self)})

    def x(self, prefix: int = MAX_PACKETS) -> np.ndarray:
        return features(self.signed, self.gap, self.length, prefix)

    def sequence_id(self) -> np.ndarray:
        """Same number for flows whose sizes and directions are exactly equal."""
        rows = np.ascontiguousarray(self.signed).view(np.dtype((np.void, self.signed.shape[1] * 2)))
        return np.unique(rows.ravel(), return_inverse=True)[1]


def _pad(col: pl.Series, dtype) -> np.ndarray:
    """Zero-pad a list column. Callers must have removed empty lists."""
    lengths = col.list.len().to_numpy()
    out = np.zeros((len(col), MAX_PACKETS), dtype)
    out[np.arange(MAX_PACKETS) < lengths[:, None]] = col.explode().to_numpy()
    return out


def load(
    weeks: Iterable[int], apps: list[str], per_app: int | None = None, root: Path = DATA
) -> Flows:
    """Load flows of ``apps`` from ``weeks``, at most ``per_app`` per app and week."""
    index = pl.DataFrame({"app": apps, "label": range(len(apps))})
    parts = []
    for week in weeks:
        df = pl.read_parquet(root / f"week-{week:02d}.parquet").join(index, on="app")
        df = df.filter(pl.col("size").list.len() > 0)
        if per_app is not None:
            rank = pl.int_range(pl.len()).shuffle(seed=week).over("app")
            df = df.filter(rank < per_app)
        parts.append(df.with_columns(weight=pl.col("app_total") / pl.len().over("app")))
    df = pl.concat(parts)
    size = _pad(df["size"], np.int16)
    return Flows(
        signed=size * _pad(df["dir"], np.int16),
        gap=_pad(df["ipt"], np.uint16),
        length=df["size"].list.len().to_numpy().astype(np.int64),
        label=df["label"].to_numpy().astype(np.int64),
        week=df["week"].to_numpy().astype(np.int64),
        weight=df["weight"].to_numpy(),
        client=df["leak_client"].to_numpy(),
        server=df["leak_server"].to_numpy(),
    )
