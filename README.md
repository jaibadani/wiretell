# Wiretell

Wiretell identifies which app an encrypted connection belongs to from packet sizes, directions and
timing. It never decrypts anything.

The goal is one trained model that gives identical answers in three places: inside the Linux kernel
(eBPF), in a server agent, and in the browser (WebAssembly).

> Work in progress. Results are added here only once they are measured.

| Part | Status |
|---|---|
| Rust flow builder for pcap and pcapng | Working, tested against NFStream |
| Weekly sample of a year of real TLS traffic | Working |
| Leakage audit and baseline models | Done, see [the audit](docs/02-leakage-audit.md) |
| Deep models, early exit, unknown apps | Next |
| Kernel classifier | Planned |
| Drift detection and retraining | Planned |
| Attack detection | Planned |
| Dashboard and browser demo | Planned |

## How honest is the score?

A random test split says 0.94. Testing the same model on later weeks says 0.86, and eight months
later 0.77. [The audit](docs/02-leakage-audit.md) explains why.

![Scores for the same model under five test sets](docs/img/leakage-audit.png)

## Try it

You need Rust and [uv](https://docs.astral.sh/uv/).

```sh
cargo run -p wiretell -- flows capture.pcapng   # one JSON line per connection
make check                                      # every lint and test
make data                                       # sample the training data (downloads several GB)
```

## Layout

| Path | What it holds |
|---|---|
| `crates/core` | Packet parsing, flow state and features. No allocation or floats in the parts the kernel uses |
| `crates/agent` | The `wiretell` command line tool |
| `ml` | Datasets, training and evaluation in Python |
| `docs` | How each part works and why |

## Data credit

Training data comes from [CESNET-TLS-Year22](https://zenodo.org/records/10608607) (CC BY 4.0).
