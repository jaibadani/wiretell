# Attacks, and hiding from the model

## Does an attack detector find new attacks?

This uses the corrected version of CIC-IDS2017, a public recording of normal office traffic and staged
attacks over five days. The detector is separate from the app model: a LightGBM on the dataset's flow
statistics. The alarm level allows one false alarm in a thousand normal connections, set on traffic kept
apart for that.

| Attack family | Connections | Shuffled test | Never seen in training | False alarms on those days | Normal traffic only |
|---|---|---|---|---|---|
| Distributed DoS | 95,144 | 100% | **100%** | 0.38% | 0.0% |
| Heartbleed | 11 | too few | **100%** | 0.16% | 0.0% |
| Password guessing | 6,933 | 99.9% | **57.3%** | 0.22% | 0.0% |
| Botnet | 736 | 100% | **50.8%** | 0.27% | 0.0% |
| Denial of service | 171,634 | 100% | **45.6%** | 0.14% | 0.3% |
| Infiltration | 36 | 100% | **19.4%** | 0.52% | 30.6% |
| Web attack | 104 | 100% | **5.8%** | 0.82% | 0.0% |
| Port scan | 230,833 | 100% | **0.2%** | 0.22% | 0.1% |

- **Shuffled test:** training and test connections are mixed. Nearly every attack looks caught.
- **Never seen in training:** the whole family is left out, with all normal traffic of its days.
- **Normal traffic only:** an isolation forest that learned from Monday, which has no attacks.

**The shuffled test says 100%, and a real new attack may be missed almost completely.** Port scans go
from 100% to 0.2%. A flood that resembles a known flood is still caught. False
alarms also rise, to as much as 0.8%, because the alarm level was set on another day.

The ranking scores look much better than this (area under the curve 0.94 to 1.00). Attacks do rank
above most normal traffic, but not above the strangest one in a thousand. With millions of connections
a day, only that top slice matters.

### Decisions

- **The corrected dataset, not the original.** The original has mislabelled and wrongly built flows, which
  its [correctors documented](https://intrusion-detection.distrinet-research.be/CNS2022/).
- **No addresses, ports or times.** One machine sends nearly every attack in this recording, so a model
  given addresses learns to recognise that machine.
- **"Attempted" attacks are left out.** They carried no attack contents, and the correctors keep them apart
  too.

Heartbleed has 11 connections and Infiltration 36, too few to conclude anything from their rows.

## What does it cost to hide from the app model?

An app could disguise its traffic. "Unprepared" is a model that does not expect it. "Retrained" is one that
learned from disguised traffic.

| Disguise | Unprepared | Retrained | Extra data | Added delay per packet |
|---|---|---|---|---|
| None | 0.86 | 0.86 | none | none |
| Pad to 128 bytes | 0.32 | 0.80 | +10% | none |
| Pad to 512 bytes | 0.12 | 0.74 | +44% | none |
| Pad to 1460 bytes | 0.06 | 0.67 | +134% | none |
| Delay up to 10 ms | 0.81 | 0.85 | none | 5 ms |
| Delay up to 100 ms | 0.66 | 0.84 | none | 50 ms |
| 10% fake packets | 0.76 | 0.82 | +10% | none |
| 50% fake packets | 0.42 | 0.74 | +50% | none |
| Pad to 1460, 50% fake, 100 ms | 0.02 | 0.29 | +250% | 50 ms |

- **Hiding from an unprepared model is cheap.** Rounding packets up to 128 bytes costs 10% more data and
  takes the score from 0.86 to 0.32.
- **Hiding from one that adapts is expensive.** Against a retrained model, only everything at once works, for
  3.5 times the data and 50 ms extra on every packet.
- These changes are applied to recorded traffic. A real app would also change its behaviour in reply to the
  delays, which this does not show.

## Questions to expect

- *So is the detector useless?* It is good at attacks like the ones it knows. The point is that the usual test
  cannot tell you how it does on new ones.
- *Why is port scanning missed?* Not investigated in detail. Scans are many tiny connections, and this detector
  judges each one by itself. Counting connections per sender would probably catch them.

Run them with `cd ml && uv run wiretell-ml evasion` and `uv run wiretell-ml attacks`.
