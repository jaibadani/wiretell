import numpy as np

from wiretell_ml.data import Flows
from wiretell_ml.evasion import delay, dummies, pad


def flows(n=200, seed=0) -> Flows:
    rng = np.random.default_rng(seed)
    length = rng.integers(1, 31, n)
    live = np.arange(30) < length[:, None]
    size = rng.integers(1, 1461, (n, 30)) * rng.choice([-1, 1], (n, 30)) * live
    gap = rng.integers(0, 500, (n, 30)) * live
    gap[:, 0] = 0
    zero = np.zeros(n, np.int64)
    return Flows(size.astype(np.int16), gap.astype(np.uint16), length, zero, zero, zero, zero, zero)


def test_padding_only_grows_packets_and_keeps_direction():
    f = flows()
    p = pad(f, 512)
    a, b = np.abs(f.signed.astype(int)), np.abs(p.signed.astype(int))
    assert (b >= a).all() and (np.sign(p.signed) == np.sign(f.signed)).all()
    assert set(np.unique(b)) <= {0, 512, 1024, 1460}


def test_delay_never_speeds_a_flow_up():
    f = flows()
    d = delay(f, 100, np.random.default_rng(1))
    assert (d.gap >= f.gap).all() and (d.gap[:, 0] == 0).all()
    assert (d.gap[np.arange(30) >= f.length[:, None]] == 0).all()


def test_fake_packets_keep_the_real_ones_in_order_and_on_time():
    f = flows()
    d = dummies(f, 0.5, np.random.default_rng(2))
    assert (d.length >= f.length).all() and d.length.max() == 30
    for i in range(len(f)):
        real, sent = f.signed[i, : f.length[i]].tolist(), iter(d.signed[i, : d.length[i]].tolist())
        found = sum(any(s == r for s in sent) for r in real)
        if d.length[i] < 30:
            assert found == len(real)
            assert d.gap[i].sum() == f.gap[i].sum()
    none = dummies(f, 0.0, np.random.default_rng(3))
    assert (none.signed == f.signed).all() and (none.gap == f.gap).all()
