"""Simulated modern traffic, app names for QUIC, and training that survives an interruption."""

import numpy as np
import pytest

from wiretell_ml import final, keep
from wiretell_ml.data import Flows
from wiretell_ml.modern import modernise, modernise_quic, move
from wiretell_ml.own import tally
from wiretell_ml.quic import tag


def one(sizes, gaps=None):
    signed, gap = np.zeros((1, 30), np.int16), np.zeros((1, 30), np.uint16)
    signed[0, : len(sizes)] = sizes
    gap[0, : len(sizes)] = gaps or [0] + [20] * (len(sizes) - 1)
    zero = np.zeros(1, np.int64)
    return Flows(signed, gap, np.array([len(sizes)]), zero, zero, np.ones(1), zero, zero)


def test_the_larger_hello_takes_two_packets_and_nothing_is_lost():
    old = one([517, -1400, -700, 80, 400, -900])
    new = modernise(old, 3)
    s = new.signed[0, : new.length[0]]
    first_answer = np.argmax(s < 0)
    assert first_answer == 2 and 1600 < s[:2].sum() < 2100
    # What follows the two hellos keeps its bytes.
    assert s[s > 0][2:].sum() == 480
    assert -s[s < 0].sum() - 3000 in (0, 1088)


def test_quic_greeting_grows_and_the_rest_stays():
    old = one([1250, -1250, -1250, -300, 60, -40, -500])
    new = modernise_quic(old, 1)
    s = new.signed[0, : new.length[0]]
    assert (s[:2] > 1190).all()
    assert s[-3:].tolist() == [60, -40, -500]


def test_a_farther_server_only_lengthens_waits_for_answers():
    old = one([500, -900, -900, 70, -300], [0, 20, 1, 5, 20])
    gap = move(old, 4).gap[0, :5]
    assert gap[1] >= 20 and gap[4] >= 20 and gap[1] - 20 == gap[4] - 20
    assert gap[[0, 2, 3]].tolist() == [0, 1, 5]


@pytest.mark.parametrize(
    ("site", "app"),
    [
        ("rr3---sn-abc.googlevideo.com", "youtube"),
        ("mail.google.com", "gmail"),
        ("www.google.co.in", "google-www"),
        ("api.github.com", "github"),
        ("notgithub.com", "other:notgithub.com"),
    ],
)
def test_sites_are_tagged(site, app):
    assert tag(site) == app


def test_own_captures_are_judged_by_site_name():
    flows = [
        {"truth": "github", "app": "github"},
        {"truth": "github", "app": None},
        {"app": "zoom"},
    ]
    assert tally(flows) == {"github": {"github": 1, None: 1}}


def test_the_teacher_goes_on_from_its_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(keep, "RUNS", tmp_path)
    monkeypatch.setattr(final, "RUNS", tmp_path)
    monkeypatch.setattr(final, "ROUNDS", 3)
    rng = np.random.default_rng(0)
    y = np.repeat(np.arange(final.K), 60)
    x = rng.integers(0, 50, (len(y), 5)) + y[:, None]
    half = final.teach(x, y)
    keep.store("teacher-v2.checkpoint", half.save_model)
    monkeypatch.setattr(final, "ROUNDS", 5)
    whole = final.teach(x, y)
    assert whole.current_iteration() == 5
    same = whole.predict(x[:50], num_iteration=3)
    assert np.allclose(same, half.predict(x[:50]))
