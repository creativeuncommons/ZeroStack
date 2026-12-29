# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T01:20:08Z`
- **Git Commit:** `60ada90` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.771 | 2.065 | 2.193 | 12.696 | 15.941 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0363 | 0.0566 | 0.0713 | 0.0941 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0031 | 0.0033 | 0.0034 | 0.0075 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0070 | 0.0078 | 0.0079 | 0.0148 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1993 | 0.2279 | 0.2492 | 0.3082 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 7.570 | 8.202 | 8.371 | 9.596 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.728 | 3.099 | 3.168 | 3.396 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0396 | 0.0585 | 0.0702 | 0.0956 | 18303.3 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0389 | 0.0518 | 0.0624 | 0.0845 | 22440.2 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0418 | 0.0707 | 0.0803 | 0.0997 | 19521.1 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 7.748 | 8.827 | 8.873 | 8.937 | 126.1 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 62.042 | 66.291 | 68.068 | 72.264 | 158.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 137.332 | 248.022 | 261.246 | 270.976 | 205.0 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 7.515 | 12.339 | 13.015 | 15.279 | 113.8 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 30.487 | 98.137 | 131.248 | 214.006 | 157.6 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 152.585 | 435.760 | 533.093 | 782.630 | 145.1 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 175.265 | 511.597 | 703.308 | 6354.149 | 135.7 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 69.790 | 234.935 | 300.776 | 447.256 | 141.8 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 8.196 | 12.788 | 13.113 | 14.364 | 18.576 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 6.905 | 8.052 | 8.412 | 13.530 | 18.272 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 7.185 | 7.810 | 9.584 | 12.371 | 134.8 |
| 8 | 120 | 48.630 | 63.575 | 69.915 | 83.162 | 157.2 |
| 32 | 320 | 226.944 | 348.555 | 383.444 | 474.596 | 126.2 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 7.473 | 8.751 | 9.957 | 7.548 | 129.3 | 0 |
| 8 | 64 | 58.703 | 102.970 | 115.073 | 58.744 | 116.3 | 0 |
| 32 | 160 | 190.943 | 352.961 | 419.461 | 190.986 | 137.4 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
