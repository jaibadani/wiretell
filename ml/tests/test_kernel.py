"""End-to-end test of the kernel program over a virtual cable. Needs root and `make ebpf`."""

import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from wiretell_ml.synth import SynthFlow, random_flows, render

ROOT = Path(__file__).resolve().parents[2]
OBJECT = ROOT / "crates/ebpf/target/bpfel-unknown-none/release/wiretell-ebpf"
MODEL = ROOT / "models/apps.wtm"

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or not OBJECT.exists() or not MODEL.exists() or not shutil.which("ip"),
    reason="needs root, iproute2, a model and the compiled kernel program",
)

NS = "wiretell-test"


def ip(*args):
    subprocess.run(["ip", *args], check=True)


@pytest.fixture
def cable():
    """A pair of connected interfaces, alone in their own network namespace."""
    subprocess.run(["ip", "netns", "del", NS], stderr=subprocess.DEVNULL)
    ip("netns", "add", NS)
    try:
        ip("-n", NS, "link", "add", "left", "type", "veth", "peer", "name", "right")
        for side in ("left", "right"):
            ip("-n", NS, "link", "set", side, "up")
        yield
    finally:
        ip("netns", "del", NS)


def inside(make):
    """Run ``make`` in the cable's namespace. Sockets stay in the namespace they were made in."""
    back = os.open("/proc/self/ns/net", os.O_RDONLY)
    with open(f"/run/netns/{NS}") as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
    try:
        return make()
    finally:
        os.setns(back, os.CLONE_NEWNET)
        os.close(back)


def raw_sender():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(("left", 0))
    return s


def watch(frames, *extra, seconds=16):
    """Send frames down the cable while the kernel program watches the far end."""
    cmd = ["ip", "netns", "exec", NS, ROOT / "target/debug/wiretell", "live", "right",
           "--model", MODEL, "--object", OBJECT, "--verify", "--seconds", str(seconds),
           *extra]  # fmt: skip
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "watching" in proc.stderr.readline()

    s = inside(raw_sender)
    start, first = time.monotonic(), frames[0][0]
    for us, frame in frames:
        wait = (us - first) / 1e6 - (time.monotonic() - start)
        if wait > 0:
            time.sleep(wait)
        s.send(frame)
    s.close()
    out, err = proc.communicate(timeout=seconds + 20)
    assert proc.returncode == 0, err
    return [json.loads(line) for line in out.splitlines()]


def test_every_connection_is_answered_once(wiretell, cable):
    flows = random_flows(150, seed=11)
    begin = min(f.start_us for f in flows)
    for f in flows:  # squeeze the start times into about a second
        f.start_us = begin + (f.start_us - begin) // 20
    answers = watch(render(flows))
    ports = [int(a["client"].rsplit(":", 1)[1]) for a in answers]
    assert sorted(ports) == sorted(f.client[1] for f in flows)
    assert all(a["packets"] <= 30 for a in answers)


def test_blocking_cuts_off_only_the_chosen_app(wiretell, cable):
    """The listener stands in for an app's server and counts what still reaches it."""
    ip("-n", NS, "addr", "add", "10.9.9.1/24", "dev", "right")
    link = subprocess.run(["ip", "-n", NS, "-j", "link", "show", "right"], capture_output=True)
    mac = bytes.fromhex(json.loads(link.stdout)[0]["address"].replace(":", ""))
    # The demo connection the model is surest of, followed by more packets.
    quick = max(
        (
            a
            for a in wiretell("classify", ROOT / "web/public/sample.pcap", "--model", MODEL)
            if a["app"] and len(a["size"]) == 30 and sum(a["gap_ms"]) < 5_000
        ),
        key=lambda a: a["confidence"],
    )
    packets = [
        (gap * 1000, size > 0, abs(size))
        for gap, size in zip(quick["gap_ms"], quick["size"], strict=True)
    ]
    packets += [(20_000, True, 100)] * 40
    flow = SynthFlow((bytes([10, 9, 9, 2]), 40_000), (bytes([10, 9, 9, 1]), 5000), 17,
                     1_700_000_000_000_000, packets)  # fmt: skip
    frames = [(us, mac + f[6:]) for us, f in render([flow])]
    app = quick["app"]
    other = "zoom" if app != "zoom" else "slack"
    sent = sum(up for _, up, _ in packets)
    before = sum(size > 0 for size in quick["size"][: quick["packets"]])

    received = {}
    for blocked in (app, other):

        def listen():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("10.9.9.1", 5000))
            s.settimeout(0.2)
            return s

        server = inside(listen)
        answers = watch(frames, "--block", blocked, "--block-confidence", "0", seconds=9)
        assert [a["nearest"] for a in answers] == [app]
        count = 0
        try:
            while server.recv(2000):
                count += 1
        except TimeoutError:
            pass
        server.close()
        received[blocked] = count
    assert received[other] == sent
    assert received[app] <= before  # nothing passes once the model has decided
