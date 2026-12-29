# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T02:08:31Z`
- **Git Commit:** `2cd6476` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.521 | 0.606 | 0.661 | 1.531 | 1.625 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0150 | 0.0156 | 0.0161 | 0.0246 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0016 | 0.0016 | 0.0017 | 0.0056 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0030 | 0.0031 | 0.0032 | 0.0052 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0707 | 0.0799 | 0.0890 | 0.1269 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 11.954 | 12.927 | 12.995 | 13.916 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 4.063 | 5.027 | 5.085 | 7.681 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0158 | 0.0178 | 0.0225 | 0.0703 | 42860.1 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.0155 | 0.0162 | 0.0165 | 0.0200 | 61752.0 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0154 | 0.0159 | 0.0165 | 0.0223 | 61997.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 12.092 | 13.829 | 13.889 | 15.078 | 79.8 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 12.030 | 13.239 | 18.977 | 1919.606 | 81.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 12.057 | 13.985 | 427.615 | 6102.304 | 81.1 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 13.984 | 14.155 | 14.212 | 17.977 | 17.982 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 12.928 | 13.891 | 14.761 | 21.969 | 22.014 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 14.027 | 15.050 | 16.816 | 19.700 | 69.5 |
| 8 | 120 | 98.136 | 120.068 | 126.023 | 130.167 | 79.7 |
| 32 | 320 | 405.280 | 513.020 | 542.295 | 630.139 | 77.3 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 13.058 | 13.810 | 13.845 | 13.099 | 77.1 | 0 |
| 8 | 64 | 86.199 | 156.068 | 188.920 | 86.224 | 80.0 | 0 |
| 32 | 160 | 335.327 | 575.942 | 665.322 | 335.369 | 80.3 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
