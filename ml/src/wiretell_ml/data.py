"""Load the weekly samples into arrays."""

from __future__ import annotations

import zlib
from collections.abc import Iterable
from dataclasses import dataclass, fields
from pathlib import Path

import numpy as np
import polars as pl

from .apps import HELD_OUT, SHIPPED
from .features import MAX_PACKETS, features, positions

DATA = Path(__file__).resolve().parents[3] / "data" / "cesnet"
QUIC = DATA.with_name("quic")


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
        """What the older experiments feed their models."""
        return positions(self.signed, self.gap, self.length, prefix)

    def shipped(self, prefix: int = MAX_PACKETS) -> np.ndarray:
        """What the shipped model sees."""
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


def join(parts: list[Flows]) -> Flows:
    return Flows(
        **{f.name: np.concatenate([getattr(p, f.name) for p in parts]) for f in fields(Flows)}
    )


def _flows(df: pl.DataFrame) -> Flows:
    size = _pad(df["size"], np.int16)
    return Flows(
        signed=size * _pad(df["dir"], np.int16),
        gap=_pad(df["ipt"], np.uint16),
        length=df["size"].list.len().to_numpy().astype(np.int64),
        label=df["label"].to_numpy().astype(np.int64),
        week=df["week"].to_numpy().astype(np.int64),
        weight=df["weight"].to_numpy().astype(np.float64),
        client=df["leak_client"].to_numpy(),
        server=df["leak_server"].to_numpy(),
    )


def load_shipped(
    weeks: Iterable[int], per_app: int, per_other: int = 0, held: bool = False, root: Path = DATA
) -> Flows:
    """TLS flows for the model that ships. The last label stands for every app not on its list.

    With ``held``, load only the apps that training never sees.
    """
    index = {a: i for i, a in enumerate(SHIPPED)}
    parts = []
    for week in weeks:
        df = pl.read_parquet(root / f"week-{week:02d}.parquet")
        df = df.filter(pl.col("size").list.len() > 0, pl.col("app").is_in(HELD_OUT) == held)
        df = df.with_columns(
            label=pl.col("app").replace_strict(index, default=len(SHIPPED), return_dtype=pl.Int64)
        )
        rank = pl.int_range(pl.len()).shuffle(seed=week).over("app")
        most = pl.when(pl.col("label") == len(SHIPPED)).then(per_other).otherwise(per_app)
        df = df.filter(rank < (per_app if held else most))
        parts.append(df.with_columns(weight=pl.col("app_total") / pl.len().over("app")))
    return _flows(pl.concat(parts))


def load_quic(
    days: Iterable[str], per_app: int, per_other: int = 40, held: bool = False, root: Path = QUIC
) -> Flows:
    """QUIC flows for the model that ships, labelled like `load_shipped`.

    One in five domains outside the app list is held out. ``week`` counts days in the order given.
    There are no client addresses, so every flow counts as its own client.
    """
    index = {a: i for i, a in enumerate(SHIPPED)}
    parts = []
    for n, day in enumerate(days):
        df = pl.read_parquet(root / f"day-{day}.parquet")
        other = pl.col("app").str.starts_with("other:")
        away = other & (pl.col("app").map_elements(_bucket, return_dtype=pl.Int64) == 0)
        df = df.filter(away == held, other | pl.col("app").is_in(SHIPPED))
        df = df.with_columns(
            label=pl.col("app").replace_strict(index, default=len(SHIPPED), return_dtype=pl.Int64),
            week=pl.lit(n),
        )
        rank = pl.int_range(pl.len()).shuffle(seed=n).over("app")
        df = df.filter(rank < pl.when(pl.col("label") == len(SHIPPED)).then(per_other)
                       .otherwise(per_app))  # fmt: skip
        df = df.with_columns(
            weight=pl.col("app_total") / pl.len().over("app"),
            leak_client=pl.int_range(pl.len()).cast(pl.UInt64) + (n << 32),
        )
        parts.append(df)
    return _flows(pl.concat(parts, how="diagonal_relaxed"))


def _bucket(name: str) -> int:
    return zlib.crc32(name.encode()) % 5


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
    return _flows(pl.concat(parts))
