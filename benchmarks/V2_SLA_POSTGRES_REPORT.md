# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-28T22:17:52Z`
- **Git Commit:** `7dfffb9` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.765 | 2.001 | 2.211 | 12.330 | 16.163 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0342 | 0.0404 | 0.0472 | 0.0731 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0033 | 0.0035 | 0.0037 | 0.0083 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0072 | 0.0082 | 0.0083 | 0.0225 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1895 | 0.2353 | 0.2858 | 0.3636 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 7.267 | 7.714 | 7.904 | 9.173 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.653 | 2.924 | 3.069 | 3.371 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0389 | 0.0548 | 0.0626 | 0.0878 | 19132.6 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0430 | 0.0751 | 0.0827 | 0.0998 | 18464.6 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0389 | 0.0528 | 0.0650 | 0.0899 | 22755.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 7.322 | 7.741 | 7.782 | 8.025 | 136.6 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 56.812 | 59.947 | 60.621 | 64.021 | 174.2 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 125.630 | 227.927 | 235.135 | 239.170 | 227.5 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 7.612 | 7.984 | 8.120 | 8.269 | 131.0 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 44.856 | 101.135 | 116.480 | 160.588 | 134.3 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 162.323 | 460.835 | 680.204 | 1045.689 | 131.9 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 157.321 | 443.581 | 588.902 | 4526.467 | 154.0 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 60.998 | 197.862 | 366.447 | 540.691 | 146.9 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 9.471 | 10.560 | 10.947 | 13.450 | 14.570 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 6.610 | 7.414 | 7.598 | 10.453 | 12.239 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 6.775 | 7.297 | 7.689 | 10.077 | 144.1 |
| 8 | 120 | 47.291 | 60.674 | 70.106 | 94.094 | 163.6 |
| 32 | 320 | 190.812 | 256.330 | 297.618 | 334.020 | 159.9 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 6.715 | 7.283 | 7.544 | 6.939 | 144.4 | 0 |
| 8 | 64 | 45.864 | 73.689 | 78.394 | 46.211 | 153.9 | 0 |
| 32 | 160 | 172.493 | 301.208 | 408.560 | 172.781 | 151.1 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
