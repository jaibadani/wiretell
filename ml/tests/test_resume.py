"""Training that is cut off and started again must end up exactly where it would have."""

import pytest

torch = pytest.importorskip("torch")

from wiretell_ml import deep, keep  # noqa: E402


class Cut(Exception):
    pass


def train(stop_at: int | None = None):
    torch.manual_seed(3)
    x, y = torch.randn(300, 4), torch.randint(0, 3, (300,))
    torch.manual_seed(4)
    model = torch.nn.Sequential(
        torch.nn.Linear(4, 16), torch.nn.Dropout(0.3), torch.nn.Linear(16, 3)
    )
    calls = 0

    def loss(rows):
        nonlocal calls
        calls += 1
        if calls == stop_at:
            raise Cut
        return torch.nn.functional.cross_entropy(model(x[rows]), y[rows])

    deep.optimise(model, loss, len(x), 5, 1e-2, 32, 0, "tiny")
    return torch.cat([p.flatten() for p in model.parameters()]), calls


def test_an_interrupted_run_ends_the_same(tmp_path, monkeypatch):
    here, outside = tmp_path / "here", tmp_path / "outside"
    monkeypatch.setattr(keep, "RUNS", here)
    whole, steps = train()

    monkeypatch.setenv("WIRETELL_KEEP", str(outside))
    monkeypatch.setattr(deep, "SAVE_EVERY", 0)
    with pytest.raises(Cut):
        train(stop_at=20)
    # The machine is gone. Only the outside copy survives.
    for f in here.iterdir():
        f.unlink()
    keep.restore()
    again, more = train()
    assert more == steps - 19
    assert torch.equal(whole, again)
