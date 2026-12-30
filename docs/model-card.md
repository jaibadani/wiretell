# Model card

**File:** `models/apps.wtm`, 24 decision trees, 25 MB (6.6 MB compressed). MIT licensed.

**Task:** given the sizes, directions and timing of a connection's first 6 to 30 packets that carry data,
name one of 49 apps or 6 background services, or answer "unknown", with a confidence. Port 443 only, and
only connections seen from their start.

**Training data:** TLS connections from [CESNET-TLS-Year22](https://zenodo.org/records/10608607), weeks 18 to
43 of 2022, and QUIC connections from [CESNET-QUICEXT-25](https://zenodo.org/records/17249078), October 2024
to April 2025. Both CC BY 4.0, from a Czech research network. Copies with today's larger openings are simulated.

| Measured on | Macro F1 | Right app | Right company |
|---|---|---|---|
| TLS, weeks 47 to 52 of 2022 | 0.80 | 81% | 92% |
| The same with larger openings simulated | 0.77 | 78% | 90% |
| QUIC, two days in May 2025 | 0.73 | 79% | 95% |
| The same with larger openings simulated | 0.68 | 73% | 92% |

Weakest: Google Drive (0.50), YouTube (0.52) and other Google apps, which are mostly mistaken for each other.
Strongest: iCloud (0.95), Microsoft Update (0.94). All of them are in `results/final.json`.

## Good uses

Learning, research, and watching your own network, for example to see which kinds of traffic use it.

## Do not use it for

- **Decisions about people.** About one in five answers is wrong, and more as the model ages.
- **Watching others without their knowledge.** App names are sensitive even without contents, and doing
  so is illegal in many places.
- **Blocking on a real network.** It will block the wrong connections.

## Known limits

- Its TLS data is from 2022 and its QUIC data from 2025. Apps that moved since, such as X, are missed.
- It learned from one country. Part of what it uses is the distance to servers, so real traffic elsewhere
  scores lower than the table.
- Today's TLS openings are simulated, not recorded.
- It calls 82% of connections from unfamiliar apps unknown. The rest get a wrong name.
- An app that pads its packets or adds delays can hide from it. See [attacks and hiding](07-attacks-and-hiding.md).
