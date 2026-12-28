# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-28T21:29:21Z`
- **Git Commit:** `66492f6` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.677 | 1.946 | 2.078 | 11.960 | 15.172 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0341 | 0.0378 | 0.0404 | 0.0676 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0032 | 0.0033 | 0.0035 | 0.0093 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0067 | 0.0069 | 0.0071 | 0.0141 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1794 | 0.2099 | 0.2302 | 0.2558 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 7.648 | 8.328 | 8.586 | 8.970 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.776 | 3.093 | 3.246 | 5.066 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0370 | 0.0413 | 0.0583 | 0.0785 | 19978.7 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0371 | 0.0451 | 0.0592 | 0.0878 | 23404.3 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0369 | 0.0467 | 0.0664 | 0.0840 | 23851.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 7.886 | 8.562 | 8.891 | 9.150 | 125.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 58.697 | 64.037 | 65.820 | 66.437 | 166.9 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 132.588 | 234.694 | 249.969 | 253.153 | 217.5 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 7.242 | 7.912 | 8.035 | 8.695 | 135.4 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 42.049 | 101.542 | 126.871 | 202.418 | 136.3 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 146.450 | 423.515 | 568.644 | 1161.891 | 144.4 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 155.879 | 463.975 | 622.448 | 5064.728 | 146.8 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 59.126 | 190.101 | 331.853 | 452.777 | 156.9 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 8.971 | 13.931 | 14.473 | 16.064 | 16.612 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 8.266 | 9.095 | 9.267 | 12.098 | 12.353 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 8.526 | 9.174 | 9.298 | 11.252 | 114.5 |
| 8 | 120 | 58.203 | 74.577 | 83.013 | 90.045 | 134.8 |
| 32 | 320 | 224.274 | 312.429 | 327.611 | 393.664 | 135.6 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 8.293 | 8.939 | 10.419 | 8.490 | 118.5 | 0 |
| 8 | 64 | 59.107 | 101.048 | 107.221 | 59.436 | 127.8 | 0 |
| 32 | 160 | 226.782 | 380.316 | 403.441 | 226.818 | 120.0 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
