# The leakage audit

Traffic classifiers are often reported at 97% or more. A large part of that can come from how the
test set was picked. This page trains the same models five times and changes only the test.

![The same model looks worse the more honest the test](img/leakage-audit.png)

| Test set | LightGBM macro F1 | 95% interval | Test flows with an exact copy in training |
|---|---|---|---|
| Random split | 0.940 | 0.936 to 0.943 | 17.3% |
| Random, exact copies removed | 0.932 | 0.928 to 0.936 | 0% |
| Clients never seen in training | 0.904 | 0.868 to 0.933 | 12.8% |
| Later weeks (3 to 7 weeks on) | 0.862 | 0.851 to 0.870 | 10.2% |
| Eight months later | 0.767 | 0.749 to 0.775 | 2.7% |

Every row uses 90,000 training flows and up to 30,000 test flows from 30 apps. The full numbers,
including 1-NN, a random forest and a majority baseline, are in `results/audit.json`.

## What it shows

- **A random split hides 8 points.** The gap grows to 17 points by the end of the year.
- **Exact copies are not the main cause here.** Removing them costs under one point. Time matters
  most, because apps and servers change.
- **The server address helps, even later** (0.919 against 0.862 a few weeks on, 0.833 against 0.767
  at the end of the year). It is still left out: it recognises known servers, not behaviour, and
  the data comes from one Czech research network, whose servers may not match yours.
- **No single feature gives the answer away.** The best one alone, the size of the first packet,
  scores 0.31.

Scores quoted anywhere else in this repository use the later weeks unless they say otherwise.

## Decisions

- **Macro F1** averages over apps, so a rare app counts as much as YouTube.
- **Intervals resample whole clients.** Flows from one client are alike, and treating them as
  independent makes intervals look far too narrow.
- **Weeks 12 and 13 are for tuning only.** Tests start at week 14.
- **The sample is balanced.** Up to 600 flows per app are drawn from one Wednesday per week.
  Weighted back to real traffic, accuracy in later weeks is 0.868.

## Questions to expect

- *Why does a new client cost less than a new month?* Clients share app versions and servers.
  Months do not.
- *Is 0.86 bad?* It is what this model would have scored if it had been deployed. The 0.94 would
  not have been seen by anyone.

Run it with `cd ml && uv run wiretell-ml audit && uv run wiretell-ml charts`.
