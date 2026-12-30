# Data

Nothing in this folder except this file is committed. `make data` rebuilds it.

## CESNET-QUICEXT-25 sample

- **Source:** [Zenodo record 17249078](https://zenodo.org/records/17249078), licensed CC BY 4.0. Real QUIC
  connections from the same network, June 2024 to May 2025.
- **What we keep:** eleven Wednesdays from October 2024 to May 2025, at most 1,500 connections per app per
  day and 40 per domain outside the app list.
- **Labels:** the dataset has the site name of each connection but no app. `quic.py` turns names into
  apps with the tags the TLS dataset uses. The name itself is not kept, only a hash of it.

## CESNET-TLS-Year22 sample

- **Source:** [Zenodo record 10608607](https://zenodo.org/records/10608607), by the CESNET and CTU
  authors, licensed CC BY 4.0. Real TLS connections from a Czech research network during 2022.
- **What we keep:** one day per week (the Wednesday, or the nearest day available), at most 600
  flows per app per day. The archive is read with range requests, so the full 30 GB is never
  stored.
- **Bias to know about:** capping flattens the natural popularity of apps. `app_total` holds the
  real count for the day, so evaluation can restore it.
- **Columns starting with `leak_`** identify clients and servers. Only the leakage audit reads them.
