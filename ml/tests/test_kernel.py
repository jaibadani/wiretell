"""End-to-end test of the kernel program over a virtual cable. Needs root and `make ebpf`."""

import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from wiretell_ml.synth import random_flows, render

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


def watch(frames, *extra, seconds=16):
    """Send frames down the cable while the kernel program watches the far end."""
    cmd = ["ip", "netns", "exec", NS, ROOT / "target/debug/wiretell", "live", "right",
           "--model", MODEL, "--object", OBJECT, "--verify", "--seconds", str(seconds),
           *extra]  # fmt: skip
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "watching" in proc.stderr.readline()

    back = os.open("/proc/self/ns/net", os.O_RDONLY)
    with open(f"/run/netns/{NS}") as ns:
        os.setns(ns.fileno(), os.CLONE_NEWNET)
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.bind(("left", 0))
    finally:
        os.setns(back, os.CLONE_NEWNET)
        os.close(back)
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
