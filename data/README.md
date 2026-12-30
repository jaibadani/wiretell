# Data

Nothing in this folder except this file is committed. `make data` rebuilds it.

## CESNET-TLS-Year22 sample

- **Source:** [Zenodo record 10608607](https://zenodo.org/records/10608607), by the CESNET and CTU
  authors, licensed CC BY 4.0. Real TLS connections from a Czech research network during 2022.
- **What we keep:** one day per week (the Wednesday, or the nearest day available), at most 600
  flows per app per day. The archive is read with range requests, so the full 30 GB is never
  stored.
- **Bias to know about:** capping flattens the natural popularity of apps. `app_total` holds the
  real count for the day, so evaluation can restore it.
- **Columns starting with `leak_`** identify clients and servers. Only the leakage audit reads them.
