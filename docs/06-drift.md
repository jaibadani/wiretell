# Keeping the model up to date

Apps change their servers and protocols, so a trained model goes stale. This page replays the year week by
week and compares ways of deciding when to retrain. Labels cost people's time, so each way is judged by its
score and by how many weeks of traffic it asked someone to label.

![Scores over the year](img/drift.png)

| When to retrain | Mean macro F1 | Last week | Weeks labelled |
|---|---|---|---|
| Never | 0.820 | 0.777 | 0 |
| When the traffic shifts | 0.825 | 0.868 | 2 |
| **When the model is less sure** | **0.884** | 0.876 | 3 |
| Three times, evenly spaced | 0.875 | 0.883 | 3 |
| Every 4 weeks | 0.910 | 0.925 | 10 |
| Every week | 0.932 | 0.936 | 41 |

A week of labels is 7,500 flows. Every week is scored before any strategy may learn from it.

## Decisions

- **Two alarms that need no labels.** The first compares the features of this week's traffic with the
  training weeks, giving more weight to features the model relies on. The second watches how sure the
  model is on average.
- **Limits come from the training weeks only.** Each of those weeks is judged by a model trained on the
  others. An alarm goes off beyond three standard deviations.
- **A new model has to earn its place.** It is compared with the current one on part of the newest
  labelled week, and is thrown away if it is not better.

## What went wrong first

The plan had only the traffic alarm. It stayed quiet until week 50, long after the score had fallen from
0.91 to about 0.80. Over the year, its value followed the score only
weakly (correlation -0.35, where -1 would be perfect). The
confidence alarm was added after seeing that, so this replay is not a fully independent test of it. Its
limit was still set without looking at the replay.

A likely reason: the overall mix of packet sizes barely moves while each app changes underneath. What
changes is which app a pattern belongs to, and comparing traffic without labels cannot see that. The
model's confidence sees part of it (correlation 0.96).

## What this does not show

- **The confidence alarm is only slightly better than a calendar.** Three evenly spaced retrainings
  score 0.875 against its 0.884. One year of data cannot settle a difference that small.
- **A fixed schedule every four weeks scores higher than both**, for three times the labels.
- **The alarm depends on the mix of apps.** The replay has equal numbers of each app. On a real network, a
  day with many hard-to-name connections also lowers confidence.

The live collector reports both signals at `/health` and to Grafana.

## Questions to expect

- *Why not retrain on the model's own answers?* It would learn its own mistakes. New behaviour is exactly
  where those answers are wrong.
- *Why does retraining help so quickly?* The newest week counts five times as much as older ones.

Run it with `cd ml && uv run wiretell-ml drift` (about 25 minutes).
