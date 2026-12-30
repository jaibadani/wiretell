# Model card

**File:** `models/apps.wtm`, 24 decision trees, 10.5 MB (3.2 MB compressed). MIT licensed.

**Task:** given the sizes, directions and timing of a connection's first 3 to 30 packets that carry
data, name one of 30 apps, or answer "unknown", with a confidence.

**Training data:** 215,503 TLS connections from [CESNET-TLS-Year22](https://zenodo.org/records/10608607)
(CC BY 4.0), weeks 0 to 11 of 2022, from a Czech research network.

| Measured on | Macro F1 |
|---|---|
| Weeks 14 to 17, 72,000 connections | 0.840 (95% interval 0.828 to 0.848) |
| Weeks 44 to 52 | 0.723 |
| Weeks 14 to 17, accuracy weighted by how common each app is | 0.839 |

Weakest apps: Office 365 (0.70), Facebook (0.72), Spotify (0.72), GitHub (0.74). Strongest: Microsoft Update
(0.97), Dropbox (0.95). All of them are in `results/final.json`.

## Good uses

Learning, research, and watching your own network, for example to see which kinds of traffic use it.

## Do not use it for

- **Decisions about people.** One in six answers is wrong, and more as the model ages.
- **Watching others without their knowledge.** App names are sensitive even without contents, and doing
  so is illegal in many places.
- **Blocking on a real network.** It will block the wrong connections.

## Known limits

- It learned from 2022. Apps have changed since, and it scores lower on newer traffic.
- It learned from one country. Part of what it uses is the distance to servers.
- It has only been tested on TLS over TCP. QUIC, which many Google and Meta apps now use, is parsed but
  was not in the training data.
- It calls only 38% of connections from unfamiliar apps unknown. The rest get a wrong name.
- An app that pads its packets or adds delays can hide from it. See [attacks and hiding](07-attacks-and-hiding.md).
