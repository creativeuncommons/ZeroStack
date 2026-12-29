# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T14:13:54Z`
- **Git Commit:** `dd0e100` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.653 | 1.821 | 1.952 | 11.895 | 14.193 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0336 | 0.0396 | 0.0506 | 0.0650 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0031 | 0.0033 | 0.0034 | 0.0084 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0069 | 0.0074 | 0.0074 | 0.0152 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1960 | 0.3582 | 0.3848 | 0.4480 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 7.495 | 8.173 | 8.302 | 8.443 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.672 | 3.058 | 3.103 | 3.443 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0648 | 0.0729 | 0.0891 | 0.1129 | 13320.2 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0387 | 0.0673 | 0.0779 | 0.1007 | 20229.2 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0391 | 0.0508 | 0.0650 | 0.0849 | 22560.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 7.976 | 8.427 | 8.572 | 8.679 | 124.6 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 59.855 | 64.203 | 65.580 | 70.209 | 162.6 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 137.638 | 231.973 | 248.167 | 254.708 | 209.4 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 6.731 | 7.593 | 7.682 | 8.329 | 145.4 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 38.932 | 96.112 | 132.920 | 275.195 | 139.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 136.055 | 401.692 | 487.437 | 656.684 | 162.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 152.860 | 468.662 | 628.005 | 5202.291 | 147.7 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 53.528 | 209.985 | 247.072 | 359.173 | 168.8 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 8.882 | 11.482 | 11.771 | 12.782 | 14.166 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 6.879 | 8.296 | 8.799 | 10.976 | 12.125 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 7.393 | 7.941 | 8.081 | 8.388 | 133.1 |
| 8 | 120 | 49.143 | 63.882 | 66.397 | 81.657 | 158.4 |
| 32 | 320 | 191.480 | 258.356 | 297.120 | 340.285 | 159.3 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 7.045 | 8.677 | 8.783 | 7.124 | 137.8 | 0 |
| 8 | 64 | 54.918 | 110.727 | 138.950 | 54.962 | 117.2 | 0 |
| 32 | 160 | 184.940 | 406.681 | 512.279 | 184.973 | 133.0 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
