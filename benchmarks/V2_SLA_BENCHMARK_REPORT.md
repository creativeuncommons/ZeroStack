# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T06:38:01Z`
- **Git Commit:** `4a97fd8` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.494 | 0.547 | 0.571 | 1.354 | 1.607 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0145 | 0.0152 | 0.0176 | 0.0226 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0015 | 0.0015 | 0.0015 | 0.0017 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0027 | 0.0028 | 0.0028 | 0.0035 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0678 | 0.0763 | 0.0810 | 0.0992 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 13.062 | 15.196 | 16.132 | 18.080 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 4.798 | 5.762 | 5.865 | 6.033 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0156 | 0.0186 | 0.0195 | 0.0212 | 50464.9 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.0152 | 0.0174 | 0.0192 | 0.0228 | 61086.8 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0155 | 0.0177 | 0.0192 | 0.0227 | 61469.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 12.968 | 16.838 | 16.943 | 17.137 | 75.3 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 12.081 | 14.090 | 17.988 | 1195.698 | 80.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 12.060 | 14.900 | 180.056 | 7637.024 | 80.9 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 14.086 | 15.239 | 17.941 | 19.937 | 21.099 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 13.762 | 15.661 | 16.334 | 22.081 | 24.042 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 15.105 | 17.031 | 17.083 | 20.363 | 64.5 |
| 8 | 120 | 105.303 | 140.859 | 153.881 | 173.779 | 73.9 |
| 32 | 320 | 400.361 | 618.112 | 702.090 | 875.614 | 70.5 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 15.152 | 17.546 | 18.002 | 15.278 | 64.6 | 0 |
| 8 | 64 | 89.215 | 171.089 | 174.506 | 89.292 | 74.8 | 0 |
| 32 | 160 | 328.930 | 639.635 | 918.878 | 329.001 | 73.9 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
