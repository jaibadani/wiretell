import numpy as np
from sklearn.metrics import f1_score

from wiretell_ml.metrics import clustered_interval, macro_f1


def test_macro_f1_matches_sklearn():
    rng = np.random.default_rng(0)
    y, p, w = rng.integers(0, 5, 999), rng.integers(0, 5, 999), rng.random(999)
    assert np.isclose(macro_f1(y, p, 5), f1_score(y, p, average="macro"))
    assert np.isclose(macro_f1(y, p, 5, w), f1_score(y, p, average="macro", sample_weight=w))


def test_interval_widens_when_flows_come_in_clusters():
    rng = np.random.default_rng(0)
    client = np.repeat(np.arange(100), 50)
    good = rng.random(100)[client] < 0.7  # each client is entirely right or entirely wrong
    y = rng.integers(0, 3, 5000)
    p = np.where(good, y, (y + 1) % 3)
    lo, hi = clustered_interval(y, p, 3, client)
    lo_flat, hi_flat = clustered_interval(y, p, 3, np.arange(5000))
    assert lo < macro_f1(y, p, 3) < hi
    assert hi - lo > 3 * (hi_flat - lo_flat)
