import polars as pl

from wiretell_ml.cesnet import COLUMNS, pick_days, reduce_day


def test_picks_the_wednesday_or_the_nearest_day():
    base = "CESNET-TLS-Year22/WEEK-2022-{}/{}/flows-1.csv.xz"
    names = [base.format("01", f"2022-01-0{d}") for d in range(3, 10)]
    names += [base.format("00", "2022-01-01"), base.format("00", "2022-01-02")]
    days = pick_days(names)
    assert "2022-01-05" in days[1]
    assert "2022-01-01" in days[0]


def test_caps_each_app_and_remembers_its_real_size(tmp_path):
    row = dict.fromkeys(COLUMNS, "1")
    ppi = "[[0, 12], [1, -1], [517, 1460], [1, 0]]"
    rows = [row | {"APP": a, "PPI": ppi, "DURATION": "0.5"} for a in ["big"] * 50 + ["small"] * 3]
    pl.DataFrame(rows).write_csv(tmp_path / "d.csv")
    df = reduce_day(tmp_path / "d.csv", week=4, cap=10, seed=1)
    got = {a: (n, t) for a, n, t in df.group_by("app").agg(pl.len(), pl.first("app_total")).rows()}
    assert got == {"big": (10, 50), "small": (3, 3)}
    first = df.row(0, named=True)
    assert (first["ipt"], first["dir"], first["size"]) == ([0, 12], [1, -1], [517, 1460])
    assert first["duration_ms"] == 500
