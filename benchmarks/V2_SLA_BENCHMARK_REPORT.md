# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T01:11:52Z`
- **Git Commit:** `60ada90` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.508 | 0.583 | 0.628 | 1.499 | 1.896 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0149 | 0.0164 | 0.0182 | 0.0228 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0015 | 0.0016 | 0.0016 | 0.0037 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0028 | 0.0029 | 0.0030 | 0.0038 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0700 | 0.0804 | 0.0844 | 0.1175 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 14.028 | 15.156 | 15.994 | 16.299 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 4.898 | 5.887 | 5.918 | 10.074 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0308 | 0.0337 | 0.0386 | 0.0847 | 25214.0 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.0239 | 0.0305 | 0.0309 | 0.0455 | 37855.8 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0168 | 0.0203 | 0.0212 | 0.0291 | 54882.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 14.821 | 15.111 | 15.124 | 15.206 | 71.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 14.048 | 190.966 | 453.954 | 890.253 | 74.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 12.643 | 688.047 | 2088.068 | 3885.678 | 76.6 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 14.994 | 17.871 | 18.410 | 23.795 | 27.060 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 14.850 | 17.412 | 18.394 | 20.164 | 20.900 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 15.196 | 17.118 | 17.240 | 19.810 | 64.5 |
| 8 | 120 | 105.179 | 128.220 | 141.741 | 196.081 | 75.1 |
| 32 | 320 | 408.121 | 554.798 | 643.303 | 849.126 | 73.0 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 13.003 | 14.165 | 18.055 | 13.093 | 75.1 | 0 |
| 8 | 64 | 107.889 | 145.698 | 163.510 | 108.010 | 73.9 | 0 |
| 32 | 160 | 415.997 | 833.261 | 965.294 | 416.068 | 56.1 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
