# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T03:35:24Z`
- **Git Commit:** `59fd4ad` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.744 | 2.018 | 2.211 | 11.612 | 25.161 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0392 | 0.0481 | 0.0615 | 0.0837 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0033 | 0.0035 | 0.0036 | 0.0141 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0067 | 0.0078 | 0.0079 | 0.0144 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1967 | 0.2314 | 0.2463 | 0.3029 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 7.779 | 8.279 | 8.559 | 10.470 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.841 | 3.141 | 3.358 | 5.402 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0366 | 0.0407 | 0.0551 | 0.0768 | 20354.2 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0364 | 0.0479 | 0.0667 | 0.0826 | 23855.7 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0369 | 0.0642 | 0.0723 | 0.0954 | 20977.6 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 7.759 | 8.365 | 8.440 | 8.981 | 127.7 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 63.108 | 67.432 | 68.522 | 69.105 | 156.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 145.621 | 260.474 | 274.216 | 276.840 | 199.8 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 8.257 | 8.945 | 9.003 | 9.505 | 120.5 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 31.870 | 77.450 | 103.136 | 157.727 | 183.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 139.625 | 376.794 | 492.671 | 743.673 | 163.8 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 167.874 | 457.330 | 609.508 | 5602.192 | 146.0 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 65.436 | 187.279 | 281.024 | 387.543 | 156.3 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 8.509 | 11.847 | 12.294 | 13.875 | 16.079 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 6.946 | 7.834 | 8.276 | 11.901 | 13.882 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 7.135 | 7.607 | 7.736 | 8.375 | 138.0 |
| 8 | 120 | 47.304 | 64.166 | 71.057 | 76.693 | 161.8 |
| 32 | 320 | 206.458 | 331.306 | 360.623 | 420.399 | 136.4 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 7.987 | 10.647 | 11.525 | 8.026 | 118.2 | 0 |
| 8 | 64 | 55.191 | 98.423 | 120.020 | 55.245 | 128.9 | 0 |
| 32 | 160 | 218.379 | 373.740 | 447.085 | 218.413 | 123.5 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
