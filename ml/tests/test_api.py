"""Collector tests against a real ClickHouse. Set CLICKHOUSE_URL to run them."""

import json
import os

import pytest

pytest.importorskip("clickhouse_connect")
pytestmark = pytest.mark.skipif("CLICKHOUSE_URL" not in os.environ, reason="needs ClickHouse")


def line(**change) -> bytes:
    flow = {
        "client": "10.0.0.2:50000", "server": "192.0.2.1:443", "proto": 6, "app": "youtube",
        "nearest": "youtube", "confidence": 0.93, "packets": 5, "size": [517, -1460, -900],
        "gap_ms": [0, 12, 1],
    }  # fmt: skip
    return json.dumps(flow | change).encode() + b"\n"


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from wiretell_ml.api import app

    with TestClient(app) as c:
        c.portal.call(app.state.db.command, "truncate table flows")
        yield c


def test_flows_are_stored_and_summed(client):
    body = line() + line(app=None, confidence=0.2) + line(confidence=0.83)
    assert client.post("/ingest", content=body).json() == {"stored": 3}
    rows = client.get("/flows").json()
    assert len(rows) == 3 and rows[0]["size"] == [517, -1460, -900]
    summary = {r["app"]: r for r in client.get("/summary").json()}
    assert summary["youtube"]["flows"] == 2
    assert summary["youtube"]["confidence"] == pytest.approx(0.88)
    assert client.get("/health").json()["unknown"] == pytest.approx(1 / 3)
    assert 'wiretell_flows_total{app="youtube"}' in client.get("/metrics").text


def test_lines_may_be_split_across_chunks(client):
    body = line() + line()
    chunks = (body[i : i + 7] for i in range(0, len(body), 7))
    assert client.put("/ingest", content=chunks).json() == {"stored": 2}


def test_a_bad_line_is_refused_but_earlier_ones_are_kept(client):
    answer = client.post("/ingest", content=line() + line(confidence=7))
    assert answer.status_code == 422 and "line 2" in answer.json()["detail"]
    assert len(client.get("/flows").json()) == 1


def test_falling_confidence_shows_in_health(client):
    client.post("/ingest", content=line(confidence=0.4) * 1000)
    health = client.get("/health").json()
    assert health["recent_confidence"] == pytest.approx(0.4)
    assert health["recent_confidence"] < health["confidence_limit"]
    assert "wiretell_recent_confidence 0.4" in client.get("/metrics").text


def test_an_empty_database_has_no_health_numbers(client):
    health = client.get("/health").json()
    assert health["flows"] == 0 and health["confidence"] is None and health["drift"] is None
