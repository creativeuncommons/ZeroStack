# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-28T08:00:27Z`
- **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.706 | 1.996 | 2.114 | 12.527 | 15.279 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0341 | 0.0381 | 0.0443 | 0.0689 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0032 | 0.0033 | 0.0034 | 0.0097 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0067 | 0.0071 | 0.0072 | 0.0137 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1876 | 0.2260 | 0.2433 | 0.2979 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 8.186 | 8.736 | 8.934 | 9.347 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.937 | 3.183 | 3.280 | 3.404 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0429 | 0.0502 | 0.0624 | 0.0934 | 18372.8 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0610 | 0.0719 | 0.0781 | 0.1109 | 16897.6 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0370 | 0.0555 | 0.0669 | 0.0854 | 23018.3 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 8.290 | 8.725 | 8.829 | 9.133 | 120.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 63.963 | 68.480 | 69.779 | 72.947 | 154.1 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 142.518 | 253.090 | 269.065 | 271.731 | 200.8 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 7.304 | 10.138 | 12.225 | 14.244 | 122.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 30.688 | 96.815 | 118.196 | 219.404 | 159.1 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 149.782 | 393.495 | 506.488 | 704.149 | 153.9 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 368.535 | 1003.838 | 1239.873 | 1878.861 | 125.8 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 120 | 13.823 | 14.789 | 15.090 | 16.705 | 19.163 |
| Streaming Chunked SSE TTFT (first chunk received) | 60 | 7.573 | 8.703 | 9.120 | 9.809 | 12.058 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
