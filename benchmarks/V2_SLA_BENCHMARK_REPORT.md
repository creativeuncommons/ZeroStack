# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T05:59:49Z`
- **Git Commit:** `6c7f88c` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.486 | 0.536 | 0.563 | 1.349 | 1.674 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0145 | 0.0154 | 0.0175 | 0.0222 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0015 | 0.0015 | 0.0016 | 0.0017 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0028 | 0.0029 | 0.0032 | 0.0038 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0674 | 0.0736 | 0.0767 | 0.0969 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 13.927 | 15.069 | 15.848 | 19.072 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 5.006 | 5.212 | 5.765 | 8.918 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0361 | 0.0367 | 0.0381 | 0.0481 | 21592.6 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.1488 | 0.1685 | 0.1700 | 0.1816 | 31726.7 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0166 | 0.0201 | 0.0203 | 0.0258 | 56182.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 13.866 | 15.179 | 15.193 | 19.425 | 72.9 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 15.003 | 161.697 | 383.763 | 992.705 | 71.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 14.846 | 1023.402 | 1829.152 | 2793.079 | 73.1 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 16.888 | 18.211 | 19.676 | 21.810 | 22.331 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 16.107 | 17.573 | 17.984 | 23.942 | 27.858 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 17.066 | 19.213 | 19.707 | 20.366 | 58.7 |
| 8 | 120 | 107.406 | 145.466 | 156.530 | 188.995 | 70.5 |
| 32 | 320 | 438.661 | 609.000 | 677.454 | 783.579 | 70.0 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 14.775 | 15.824 | 16.628 | 14.936 | 68.9 | 0 |
| 8 | 64 | 105.033 | 150.072 | 199.793 | 105.149 | 69.3 | 0 |
| 32 | 160 | 454.181 | 635.021 | 696.731 | 454.558 | 67.8 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
