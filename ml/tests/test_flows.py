"""The Rust flow builder must agree with the flows we generated, and with NFStream."""

import pytest

from wiretell_ml.synth import random_flows, render, write_pcap, write_pcapng


@pytest.fixture(scope="module")
def flows():
    return random_flows(400, seed=7)


def expected(f):
    """First 30 payload packets as (signed size, gap in ms)."""
    gaps = [0] + [g // 1000 for g, _, _ in f.packets[1:30]]
    return [(s if up else -s, g) for (_, up, s), g in zip(f.packets[:30], gaps, strict=True)]


def by_port(rows):
    out = {}
    for r in rows:
        port = int(r["client"].rsplit(":", 1)[1])
        assert port not in out, "a flow was split"
        sizes = [s if up else -s for s, up in zip(r["size"], r["up"], strict=True)]
        out[port] = list(zip(sizes, r["gap_ms"], strict=True))
    return out


@pytest.mark.parametrize("kind", ["pcap", "pcapng", "pcapng-micros"])
def test_recovers_generated_flows(wiretell, tmp_path, flows, kind):
    path = tmp_path / "x.cap"
    frames = render(flows)
    if kind == "pcap":
        write_pcap(path, frames)
    else:
        write_pcapng(path, frames, nanos=kind == "pcapng")
    got = by_port(wiretell("flows", path))
    assert got == {f.client[1]: expected(f) for f in flows}


def test_matches_nfstream(wiretell, tmp_path, flows):
    nfstream = pytest.importorskip("nfstream")
    path = tmp_path / "x.pcap"
    # NFStream merges VLAN-tagged flows differently, so compare untagged traffic only.
    untagged = [f for f in flows if not f.vlan]
    write_pcap(path, render(untagged))
    theirs = {}
    # accounting_mode=3 measures transport payload, the same quantity we store.
    stream = nfstream.NFStreamer(
        source=str(path), splt_analysis=255, accounting_mode=3, statistical_analysis=False,
        idle_timeout=65, active_timeout=300, n_dissections=0,
    )  # fmt: skip
    for f in stream:
        sizes = [
            s if d == 0 else -s for s, d in zip(f.splt_ps, f.splt_direction, strict=True) if s > 0
        ][:30]
        theirs.setdefault(f.src_port, []).append((f.id, sizes))
    merged = {p: [s for _, part in sorted(v) for s in part][:30] for p, v in theirs.items()}
    ours = {p: [s for s, _ in v] for p, v in by_port(wiretell("flows", path)).items()}
    assert ours == merged
