# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T14:06:17Z`
- **Git Commit:** `dd0e100` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.519 | 0.643 | 0.719 | 1.483 | 1.629 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0155 | 0.0158 | 0.0160 | 0.0350 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0016 | 0.0017 | 0.0017 | 0.0018 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0030 | 0.0030 | 0.0030 | 0.0035 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0715 | 0.0775 | 0.0836 | 0.1343 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 11.898 | 15.974 | 19.614 | 23.616 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 4.123 | 5.015 | 6.073 | 8.474 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0150 | 0.0152 | 0.0154 | 0.0198 | 55171.4 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.0157 | 0.0164 | 0.0175 | 0.0225 | 60568.0 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0162 | 0.0452 | 0.0502 | 0.1164 | 25713.7 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 13.912 | 15.127 | 15.819 | 16.072 | 72.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 12.078 | 14.919 | 22.940 | 1671.917 | 79.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 12.092 | 16.069 | 724.072 | 7387.304 | 78.3 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 14.073 | 15.822 | 16.127 | 17.077 | 22.010 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 15.268 | 16.823 | 17.451 | 22.565 | 22.920 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 16.076 | 17.942 | 18.049 | 20.911 | 61.7 |
| 8 | 120 | 109.038 | 151.667 | 162.863 | 215.991 | 70.1 |
| 32 | 320 | 385.715 | 580.108 | 623.216 | 768.448 | 76.5 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 13.956 | 15.114 | 15.463 | 14.068 | 70.3 | 0 |
| 8 | 64 | 91.639 | 141.048 | 153.648 | 91.699 | 81.0 | 0 |
| 32 | 160 | 318.728 | 725.028 | 870.492 | 318.793 | 76.8 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
