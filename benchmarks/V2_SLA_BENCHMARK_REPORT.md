# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T03:25:39Z`
- **Git Commit:** `59fd4ad` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.508 | 0.594 | 0.663 | 1.467 | 1.938 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0151 | 0.0155 | 0.0183 | 0.0242 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0015 | 0.0016 | 0.0016 | 0.0017 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0029 | 0.0030 | 0.0030 | 0.0037 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0708 | 0.0783 | 0.0833 | 0.1171 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 11.951 | 12.094 | 13.020 | 14.967 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 4.062 | 4.141 | 4.989 | 8.031 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0155 | 0.0163 | 0.0181 | 0.0375 | 50791.1 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.0154 | 0.0158 | 0.0160 | 0.0183 | 62873.8 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0155 | 0.0158 | 0.0161 | 0.0190 | 62424.1 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 12.070 | 12.867 | 12.903 | 13.091 | 82.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 12.043 | 12.873 | 14.083 | 1239.278 | 82.1 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 12.025 | 12.923 | 20.922 | 7124.346 | 82.1 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 13.998 | 14.563 | 15.103 | 18.128 | 30.883 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 13.044 | 14.001 | 14.951 | 22.008 | 22.037 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 13.979 | 14.065 | 14.104 | 17.680 | 71.8 |
| 8 | 120 | 92.020 | 136.081 | 144.975 | 163.723 | 82.4 |
| 32 | 320 | 323.951 | 547.901 | 581.146 | 772.767 | 82.2 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 12.912 | 12.960 | 12.984 | 12.965 | 79.8 | 0 |
| 8 | 64 | 79.893 | 153.960 | 179.924 | 79.956 | 81.8 | 0 |
| 32 | 160 | 309.935 | 567.123 | 697.988 | 310.118 | 80.5 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
