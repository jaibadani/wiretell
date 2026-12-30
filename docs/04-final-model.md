# The model that ships

The best model from the last page is about 40 MB of decimal numbers, which cannot run in the kernel. It
is used as a teacher. A small forest of whole numbers learns to copy it, and that one ships.

| | Teacher (LightGBM) | Shipped forest |
|---|---|---|
| Macro F1, weeks 14 to 17 | 0.896 | 0.840 (0.828 to 0.848) |
| Macro F1, weeks 44 to 52 | | 0.723 |
| Trees | 5,490 | 24 |
| Runs in | Python | Linux kernel, server, browser |

The 5 to 6 points lost are the price of running in the kernel.

## Decisions

- **Learn from the teacher's opinions, not the labels.** "70% Skype, 25% Teams" teaches more than
  "Skype". The small forest predicts the teacher's 30 probabilities.
- **Few deep trees.** The kernel limits the total number of steps. Of the shapes tried, the best
  with 24 trees of up to 28 levels scored 0.888 on the validation weeks, and the best with 48 trees
  of 16 levels scored 0.868.
- **Answer early when sure.** The model looks after 3, 5 and 10 packets. If it is sure enough it
  answers there, otherwise it waits for 30 packets or the end. The threshold was picked on the
  validation weeks to lose at most half a point. It needs 8.4 packets on average.
- **Repair the confidence.** The raw vote share is off by 10 points on average. A table fitted on the
  validation weeks brings that to 1.8 points, so "80%" really means about 80%.
- **Be able to say "unknown".** The cut-off was chosen on validation data, without looking at the
  unknown apps.

| Forced to answer after | 3 packets | 5 | 10 | 30 |
|---|---|---|---|---|
| Macro F1 | 0.663 | 0.786 | 0.834 | 0.844 |

## Apps it has never seen

Ten apps were left out of training. The shipped model calls 38% of their connections unknown, while
wrongly doing so for 8% of connections it should know. It varies a lot: 72% of EA Games is caught and
only 17% of Tinder. The teacher separates known from unknown better (area under the curve 0.90
against 0.80). **This is the weakest part of the project.** Treat a named app as "most similar to", not
as proof.

## A training failure worth knowing about

The first teacher scored 0.88 after 50 rounds and 0.18 after 150. A likely
cause is a known weakness of boosting with many classes: a leaf holding almost no uncertainty gets an
enormous value, and the following trees chase it. The fix has two parts: every step is capped (`max_delta_step`), and training keeps the round that did best
on the validation weeks. Export also stops if the teacher is worse than the plain model.

## What it looks at

The teacher's average SHAP values rank these highest: the wait before the second packet, the largest
packet received, and the sizes of the first few packets. The sizes come from the start of the
encrypted handshake, which differs between servers and apps.

**The wait before the second packet is mostly the distance to the server.** That is real information,
but it was measured from one network in the Czech Republic. From another country the same app will
have a different wait, so expect lower scores there until the model is retrained on local traffic
([guide](09-your-own-traffic.md)). This was not measured.

## Questions to expect

- *Why a random forest as the copy?* Its answer is a plain average of votes, so it needs only
  comparisons and additions. That suits the kernel.
- *Why macro F1?* Every app counts equally. Weighted by how common the apps really are, accuracy is
  84%.
- *Could it be more accurate?* Yes. The teacher shows 0.90 is possible. A bigger forest closes part
  of the gap at the cost of memory.

Run it with `cd ml && uv run wiretell-ml final`, then `make web`.
