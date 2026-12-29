# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T06:07:32Z`
- **Git Commit:** `6c7f88c` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 2.095 | 2.345 | 2.750 | 13.628 | 15.818 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0707 | 0.0780 | 0.0833 | 0.0947 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0063 | 0.0067 | 0.0068 | 0.0137 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0134 | 0.0148 | 0.0160 | 0.0297 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.3550 | 0.3978 | 0.4150 | 0.6909 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 7.868 | 13.707 | 14.676 | 40.165 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 3.013 | 5.995 | 8.259 | 13.803 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0393 | 0.0493 | 0.0756 | 0.0934 | 19045.2 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0384 | 0.0473 | 0.0597 | 0.0841 | 23134.6 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0387 | 0.0553 | 0.0722 | 0.0955 | 22492.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 8.695 | 19.212 | 23.697 | 50.739 | 82.8 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 64.886 | 71.678 | 74.496 | 114.900 | 141.2 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 141.324 | 270.523 | 284.647 | 466.625 | 190.2 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 8.282 | 8.647 | 9.139 | 9.148 | 119.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 28.284 | 82.867 | 111.605 | 161.426 | 181.6 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 190.348 | 538.914 | 662.253 | 883.137 | 121.0 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 157.252 | 417.262 | 531.356 | 5270.090 | 156.6 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 87.992 | 331.102 | 438.879 | 555.853 | 107.3 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 9.049 | 14.590 | 16.491 | 18.960 | 20.712 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 7.386 | 8.590 | 9.156 | 13.028 | 15.059 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 7.849 | 8.504 | 8.680 | 9.257 | 125.6 |
| 8 | 120 | 50.334 | 70.322 | 79.104 | 93.877 | 148.2 |
| 32 | 320 | 204.148 | 271.490 | 312.421 | 380.259 | 150.1 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 7.760 | 8.645 | 8.941 | 7.985 | 128.6 | 0 |
| 8 | 64 | 50.928 | 94.480 | 100.483 | 50.959 | 135.3 | 0 |
| 32 | 160 | 182.636 | 332.437 | 389.399 | 182.780 | 138.9 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
