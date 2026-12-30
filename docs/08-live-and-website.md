# The live setup and the website

There are two ways to see Wiretell work. The website runs the classifier inside the browser. The live setup
watches a real network interface.

## In the browser

The Rust classifier is compiled to WebAssembly (about 190 KB) and downloads the same model file the
kernel uses (6.6 MB compressed). A capture you open is read on your own computer and never uploaded.
Beside each guess the page shows the site name found in the capture, which the model never sees. When no
single app is likely enough but one company is, it says "Something from Google" instead of nothing.
The sample on the front page is 60 real connections picked at random from weeks the model never saw:
48 from apps it knows and 12 from apps it does not. It gets some wrong, and the page says which.

```sh
make web                                        # needs Rust
cd web && pnpm install && pnpm dev
```

## Live

```
kernel → agent → collector (FastAPI) → ClickHouse
                      ├── live page, one event per connection
                      └── Prometheus → Grafana
```

```sh
docker compose up --build
sudo target/release/wiretell live eth0 | curl -sNT - http://localhost:8000/ingest
```

| Address | What it shows |
|---|---|
| `localhost:3000/live` | Every connection as it is decided |
| `localhost:3001` | Grafana: apps, confidence, packets needed, signs of drift |
| `localhost:8000/docs` | The collector's interface |

## Decisions

- **Only facts about a connection leave the kernel**: addresses, packet sizes and timing. No contents.
- **Everything listens on this machine only.** The collector has no login. Do not open its ports.
- **The page cannot slow the collector.** Each open page has a queue of 200 events. A slow page loses old
  ones.
- **ClickHouse deletes rows after 30 days.** Addresses say who talked to whom, so they should not pile up.

## Questions to expect

- *Why ClickHouse?* It stores columns, so counting millions of connections by app reads only the columns
  involved.
- *Why not send packets to the server?* It would double the traffic and expose contents. The kernel
  sends one short record per connection.
