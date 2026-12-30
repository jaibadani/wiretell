# Wiretell

Wiretell tells which app an encrypted connection belongs to from the size, direction and timing of its
first packets. It never decrypts anything.

One trained model runs in three places: **inside the Linux kernel** (eBPF), in a server program, and **in
your browser** (WebAssembly). On 100,000 recorded connections the kernel, the server and Python gave
exactly the same answers.

**Try it: [wiretell.vercel.app](https://wiretell.vercel.app)**

![The demo naming connections](docs/img/demo.gif)

## Results

| Question | Answer |
|---|---|
| How good is it on later recordings, 49 apps? | Macro F1 **0.80** on TLS and **0.73** on QUIC for the copy that runs in the kernel, 0.88 and 0.81 for the large model |
| And on today's larger openings? | 0.77 and 0.68, on simulated traffic. The first version scored 0.05 and 0.01 |
| How many packets does it need? | 15 on average, 30 at most |
| How fast is it in the kernel? | 4.8 µs per connection, and 4% less throughput on a 15 Gbit/s stream |
| Does it notice apps it never saw? | Mostly: 82% are called unknown |
| Where is it weak? | It mixes up apps of one company (YouTube and other Google apps), and misses X, which has moved since the data was recorded |
| Does it stay good? | No. It falls from 0.91 to 0.78 within the year unless it is retrained |
| Can an app hide from it? | Yes, cheaply if nobody expects it. Padding packets for 10% more data drops the score from 0.86 to 0.32, or 0.80 once the model is retrained |

Macro F1 counts every app equally, and 1.00 is perfect.

### The first version failed on real traffic, and why

It scored 0.84 on its test set and got almost everything wrong on traffic from late 2026. Browsers had changed
how they open a connection, much of the web had moved to QUIC, and it gave app names to things that are not
web traffic. Retraining with QUIC data and simulated modern openings brought most of the test score back.
Real browsing far from the network it learned from still scores clearly lower. The website now shows the real site name beside each guess, so you can check it yourself. [What changed](docs/04-final-model.md)

### A random test split flatters the model

The usual random split says 0.94. The same model on later weeks says 0.86, and eight months later 0.77.
The table above uses later recordings. [How the audit was done](docs/02-leakage-audit.md)

![Scores for the same model under five test sets](docs/img/leakage-audit.png)

### The model is a better drift alarm than the traffic

Watching the traffic for a shift, the usual advice, stayed quiet until week 50. Watching the model's own
confidence brought the yearly average from 0.82 to 0.88 with three weeks of labels, slightly better than
three evenly spaced retrainings. [The replay](docs/06-drift.md)

![Scores over the year for three ways of retraining](docs/img/drift.png)

### Attack detectors mostly find what they have seen

With training and test connections shuffled together, a detector catches practically every attack. Leave one
attack family out of training and it finds 100% of distributed floods, half of the botnet traffic and 0.2% of
port scans. [The tests](docs/07-attacks-and-hiding.md)

## How it works

```
capture or live interface
  → flow builder (Rust, shared)       first 30 packets with data, per connection
  → 24 decision trees (whole numbers) after 6, 10, 16 or 30 packets
  → app, confidence, or "unknown"
        ├── kernel:  eBPF program on the interface, can block an app
        ├── server:  agent → FastAPI → ClickHouse → live page, Prometheus, Grafana
        └── browser: WebAssembly, nothing is uploaded
```

The large model is LightGBM, picked over a CNN, a GRU and a transformer trained on the same data. It teaches
the small forest that ships.

| Path | What it holds |
|---|---|
| `crates/core` | Packet parsing, features and the tree walk. No floats in the parts the kernel uses |
| `crates/ebpf` | The kernel program |
| `crates/agent` | The `wiretell` command line tool |
| `crates/web`, `web` | The browser build and the website |
| `ml` | Training, evaluation and the live collector in Python |
| `docs` | One short page per part: what was done, why, and questions to expect |

## Try it

You need Rust and [uv](https://docs.astral.sh/uv/).

```sh
cargo run --release -p wiretell -- classify capture.pcapng   # one answer per connection
make check                                                   # every lint and test
```

Running it in the kernel needs Linux and root: [guide](docs/05-kernel.md). For the live dashboard:
[guide](docs/08-live-and-website.md). To test it on your own traffic: [guide](docs/09-your-own-traffic.md).

To rebuild every result, run `make data`, then `wiretell-ml audit`, `train`, `final`, `drift`, `evasion` and
`attacks` in `ml`. It takes a few hours on four CPU cores. Training continues where it stopped if it is
interrupted.

## Please use it responsibly

Watch only networks you own or are allowed to watch. The [model card](docs/model-card.md) lists what the model
is not fit for.

## Credit

Training data: [CESNET-TLS-Year22](https://zenodo.org/records/10608607) and
[CESNET-QUICEXT-25](https://zenodo.org/records/17249078) (both CC BY 4.0). Attack data: the
[corrected CIC-IDS2017](https://intrusion-detection.distrinet-research.be/CNS2022/) by Liu, Engelen and
others. Code: MIT.
