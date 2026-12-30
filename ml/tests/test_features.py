import numpy as np

from wiretell_ml.features import SHIPPED_NAMES, features


def test_matches_the_worked_example_in_the_rust_tests():
    signed = np.zeros((1, 30), np.int16)
    gap = np.zeros((1, 30), np.uint16)
    signed[0, :3], gap[0, :3] = [517, -1460, -900], [0, 12, 1]
    x = features(signed, gap, np.array([3]), prefix=2)[0]
    assert len(x) == len(SHIPPED_NAMES)
    assert x[:2].tolist() == [1460, 0]
    assert x[24:27].tolist() == [517, -1460, 0]
    assert x[-11:].tolist() == [1, 517, 12, 2, 1, 517, 1460, 517, 1460, 1, 12]


def test_rust_and_python_features_are_identical(wiretell, tmp_path):
    from wiretell_ml.synth import random_flows, render, write_pcap

    write_pcap(tmp_path / "x.pcap", render(random_flows(300, seed=3)))
    for prefix in (1, 5, 30):
        rows = wiretell("flows", tmp_path / "x.pcap", "--features", prefix)
        signed = np.zeros((len(rows), 30), np.int16)
        gap = np.zeros((len(rows), 30), np.uint16)
        for i, r in enumerate(rows):
            n = len(r["size"])
            signed[i, :n] = np.where(r["up"], r["size"], -np.array(r["size"]))
            gap[i, :n] = r["gap_ms"]
        length = np.array([len(r["size"]) for r in rows])
        rust = np.array([r["features"] for r in rows])
        assert (features(signed, gap, length, prefix) == rust).all()
