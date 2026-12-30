# Comparing models

Every model trained on the same 215,503 flows from weeks 0 to 11, was tuned on weeks 12 and 13, and
was tested once on 72,000 flows from weeks 14 to 17.

| Model | Macro F1 | 95% interval | Size | Time for one flow | Training |
|---|---|---|---|---|---|
| **LightGBM** (6,000 boosted trees) | **0.891** | 0.881 to 0.898 | 39.7 MB | 1.48 ms | 1.5 min |
| CNN | 0.823 | 0.813 to 0.828 | 1.0 MB | 0.35 ms | 3 min |
| GRU | 0.790 | 0.776 to 0.798 | 1.1 MB | 1.86 ms | 9 min |
| Transformer, pretrained | 0.739 | 0.724 to 0.747 | 1.1 MB | 0.77 ms | 16 min + pretraining |
| Transformer | 0.683 | 0.671 to 0.691 | 1.1 MB | 0.65 ms | 17 min |

Times are for one flow at a time on one machine with four CPU cores and no graphics card.

## Does pretraining save labels?

The transformer was first shown the training flows without labels. It learned to fill in the size
and direction of hidden packets. Then it was trained on a share of the labels.

| Labels used | LightGBM | Transformer, pretrained | Transformer |
|---|---|---|---|
| 1% (about 2,150 flows) | 0.593 | 0.382 | 0.215 |
| 10% | 0.813 | 0.545 | 0.452 |
| 100% | 0.891 | 0.739 | 0.683 |

Pretraining helps at every size, and most when labels are scarce. It does not close the gap to
trees.

## Decisions

- **LightGBM wins and is used from here on.** It is the most accurate and the quickest to train.
  Its size and speed are a problem for the kernel, which the next page solves.
- **This is a comparison on a small budget.** The networks have about 300,000 parameters and got six
  passes over the data. Larger ones trained for longer on a graphics card may well do better. The
  transformer in particular had not finished improving.

## Questions to expect

- *Why do trees win?* The input is a short table of 68 meaningful numbers, such as "size of the third
  packet". Trees can split on exact sizes, which are a strong hint in this data. Networks have to
  learn sharp cut-offs from smooth functions.
- *Why not combine them?* An average could be a little better, but it would make the kernel version
  harder to explain for a small gain.
- *What happens if training is interrupted?* It saves its state every minute and continues from
  there. A test checks that the result is bit for bit the same.

Run it with `cd ml && uv run --extra deep wiretell-ml train` (about 90 minutes).
