import numpy as np

from wiretell_ml.shift import Reference


class Booster:
    """Stands in for a trained model that relies on the first feature only."""

    def feature_importance(self, kind):
        return np.array([1.0, 0.0])


def test_only_shifts_the_model_cares_about_count():
    rng = np.random.default_rng(0)
    x = rng.integers(0, 1000, (5000, 2))
    ref = Reference.of(x, Booster())
    same = rng.integers(0, 1000, (5000, 2))
    assert ref.score(same) < 0.01
    ignored = same + np.array([0, 500])
    assert ref.score(ignored) < 0.01
    assert ref.score(same + np.array([500, 0])) > 0.5
