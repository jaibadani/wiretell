"""Collects decisions from agents, stores them in ClickHouse and streams them to the dashboard.

Feed it with ``wiretell live eth0 | curl -sNT - http://localhost:8000/ingest``. It has no login, so
keep it on a private network.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections import deque
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import clickhouse_connect
import numpy as np
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel, Field, ValidationError, model_validator

from .features import MAX_PACKETS, features
from .shift import Reference

BATCH = 500
WINDOW = 1_000  # flows the live drift score looks back on
UNKNOWN = "unknown"

SCHEMA = """
create table if not exists flows (
    seen DateTime64(3, 'UTC'),
    client String,
    server String,
    proto UInt8,
    app LowCardinality(String),
    nearest LowCardinality(String),
    confidence Float32,
    packets UInt8,
    blocked Bool,
    size Array(Int16),
    gap_ms Array(UInt16)
) engine = MergeTree order by (seen, app) ttl toDateTime(seen) + interval 30 day
"""

FLOWS = Counter("wiretell_flows_total", "Connections classified", ["app"])
BLOCKED = Counter("wiretell_blocked_total", "Connections blocked", ["app"])
CONFIDENCE = Histogram(
    "wiretell_confidence", "Confidence of answers", buckets=[i / 10 for i in range(1, 11)]
)
PACKETS = Histogram(
    "wiretell_packets_needed", "Packets before answering", buckets=[6, 10, 16, 23, 30]
)
DRIFT = Gauge("wiretell_drift_score", "Shift of live traffic from the training data")
DOUBT = Gauge("wiretell_recent_confidence", "Mean confidence of the latest connections")
for gauge in (DRIFT, DOUBT):
    gauge.set(float("nan"))  # until enough flows have been seen


class Decision(BaseModel):
    client: str = Field(max_length=60)
    server: str = Field(max_length=60)
    proto: int = Field(ge=0, le=255)
    app: str | None = Field(default=None, max_length=40)
    nearest: str = Field(max_length=40)
    confidence: float = Field(ge=0, le=1)
    packets: int = Field(ge=1, le=MAX_PACKETS)
    blocked: bool = False
    size: list[Annotated[int, Field(ge=-32768, le=32767)]] = Field(max_length=MAX_PACKETS)
    gap_ms: list[Annotated[int, Field(ge=0, le=65535)]] = Field(max_length=MAX_PACKETS)

    @model_validator(mode="after")
    def same_length(self) -> Decision:
        if len(self.size) != len(self.gap_ms):
            raise ValueError("size and gap_ms must have the same length")
        return self


class Drift:
    """Compares recent flows with the training data, using the file written by ``export``."""

    def __init__(self, path: Path):
        self.recent: deque[Decision] = deque(maxlen=WINDOW)
        self.reference = json.loads(path.read_text()) if path.exists() else None

    def confidence(self) -> float | None:
        """A falling value was the better alarm of the two in docs/06-drift.md."""
        if len(self.recent) < WINDOW // 4:
            return None
        return sum(d.confidence for d in self.recent) / len(self.recent)

    def score(self) -> float | None:
        if self.reference is None or len(self.recent) < WINDOW // 4:
            return None
        n = len(self.recent)
        signed, gap = np.zeros((n, MAX_PACKETS), np.int16), np.zeros((n, MAX_PACKETS), np.uint16)
        length = np.array([len(d.size) for d in self.recent])
        for i, d in enumerate(self.recent):
            signed[i, : length[i]], gap[i, : length[i]] = d.size, d.gap_ms
        r = self.reference
        return Reference(
            [np.array(e) for e in r["edges"]], [np.array(s) for s in r["share"]],
            np.array(r["weight"]),
        ).score(features(signed, gap, length))  # fmt: skip


class Hub:
    """Hands each new flow to every open dashboard. A slow one loses old flows, never memory."""

    def __init__(self):
        self.queues: set[asyncio.Queue[str]] = set()

    def publish(self, row: str) -> None:
        for q in self.queues:
            if q.full():
                q.get_nowait()
            q.put_nowait(row)


@asynccontextmanager
async def lifespan(app: FastAPI):
    url = os.environ.get("CLICKHOUSE_URL", "http://localhost:8123")
    app.state.db = await clickhouse_connect.get_async_client(
        dsn=url, username=os.environ.get("CLICKHOUSE_USER", "default"),
        password=os.environ.get("CLICKHOUSE_PASSWORD", ""),
    )  # fmt: skip
    await app.state.db.command(SCHEMA)
    app.state.hub = Hub()
    reference = os.environ.get("WIRETELL_REFERENCE", "../models/reference.json")
    app.state.drift = Drift(Path(reference))
    yield
    await app.state.db.close()


app = FastAPI(title="Wiretell", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("WIRETELL_ORIGINS", "http://localhost:3000").split(","),
    allow_methods=["GET"],
)


def database(request: Request):
    return request.app.state.db


Database = Annotated[object, Depends(database)]
Minutes = Annotated[int, Query(ge=1, le=7 * 24 * 60)]


@app.put("/ingest")  # what `curl -T` sends
@app.post("/ingest")
async def ingest(request: Request, db: Database) -> dict[str, int]:
    """Accept JSON lines for as long as the agent keeps sending them."""
    state, rows, stored = request.app.state, [], 0

    async def flush() -> None:
        nonlocal rows, stored
        if rows:
            await db.insert("flows", rows, column_names=[
                "seen", "client", "server", "proto", "app", "nearest", "confidence", "packets",
                "blocked", "size", "gap_ms"])  # fmt: skip
            stored, rows = stored + len(rows), []
            if (score := state.drift.score()) is not None:
                DRIFT.set(score)
            if (sure := state.drift.confidence()) is not None:
                DOUBT.set(sure)

    def take(line: bytes) -> None:
        try:
            d = Decision.model_validate_json(line)
        except ValidationError as e:
            raise HTTPException(
                422, f"line {stored + len(rows) + 1}: {e.errors()[0]['msg']}"
            ) from e
        seen, name = datetime.now(UTC), d.app or UNKNOWN
        rows.append([seen, d.client, d.server, d.proto, name, d.nearest, d.confidence, d.packets,
                     d.blocked, d.size, d.gap_ms])  # fmt: skip
        FLOWS.labels(name).inc()
        if d.blocked:
            BLOCKED.labels(name).inc()
        CONFIDENCE.observe(d.confidence)
        PACKETS.observe(d.packets)
        state.drift.recent.append(d)
        state.hub.publish(json.dumps({"seen": seen.isoformat()} | d.model_dump()))

    rest = b""
    try:
        async for chunk in request.stream():
            *lines, rest = (rest + chunk).split(b"\n")
            if len(rest) > 10_000:
                raise HTTPException(413, "a line is too long")
            for line in filter(None, lines):
                take(line)
            # A live agent sends a few lines at a time, so do not wait for a full batch.
            await flush()
        if rest.strip():
            take(rest)
    finally:
        await flush()
    return {"stored": stored}


@app.get("/flows")
async def flows(db: Database, limit: Annotated[int, Query(ge=1, le=500)] = 100) -> list[dict]:
    r = await db.query("select * from flows order by seen desc limit {n:UInt32}", {"n": limit})
    return list(r.named_results())


@app.get("/summary")
async def summary(db: Database, minutes: Minutes = 60) -> list[dict]:
    """Per app: connections, mean confidence and mean packets needed."""
    r = await db.query(
        "select app, count() as flows, avg(confidence) as confidence, avg(packets) as packets "
        "from flows where seen > now() - toIntervalMinute({m:UInt32}) group by app "
        "order by flows desc", {"m": minutes},
    )  # fmt: skip
    return list(r.named_results())


@app.get("/health")
async def health(request: Request, db: Database, minutes: Minutes = 60) -> dict:
    """Signs that the model no longer fits the traffic. None of them needs labels."""
    r = await db.query(
        "select count(), avg(confidence), avg(app = 'unknown') from flows "
        "where seen > now() - toIntervalMinute({m:UInt32})", {"m": minutes},
    )  # fmt: skip
    count, confidence, unknown = r.result_rows[0]
    drift = request.app.state.drift
    return {
        "flows": count,
        "confidence": confidence if count else None,
        "unknown": unknown if count else None,
        "drift": drift.score(),
        "drift_limit": drift.reference and drift.reference["limit"],
        "recent_confidence": drift.confidence(),
        "confidence_limit": drift.reference and drift.reference["confidence_limit"],
    }


@app.get("/stream")
async def stream(request: Request) -> StreamingResponse:
    hub: Hub = request.app.state.hub
    q: asyncio.Queue[str] = asyncio.Queue(200)

    async def events():
        hub.queues.add(q)
        try:
            yield ": connected\n\n"
            while True:
                try:
                    yield f"data: {await asyncio.wait_for(q.get(), 15)}\n\n"
                except TimeoutError:
                    yield ": still here\n\n"  # keeps proxies from closing a quiet stream
        finally:
            hub.queues.discard(q)

    return StreamingResponse(events(), media_type="text/event-stream")


@app.get("/metrics")
async def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
