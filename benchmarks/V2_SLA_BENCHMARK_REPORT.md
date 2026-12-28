# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-28T22:26:20Z`
- **Git Commit:** `7dfffb9` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.543 | 0.683 | 0.763 | 1.485 | 2.054 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0149 | 0.0160 | 0.0187 | 0.0282 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0015 | 0.0017 | 0.0019 | 0.0034 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0029 | 0.0030 | 0.0030 | 0.0068 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0715 | 0.0828 | 0.0914 | 0.1508 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 12.931 | 14.974 | 15.029 | 15.944 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 4.963 | 5.144 | 5.161 | 6.124 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0155 | 0.0160 | 0.0164 | 0.0244 | 45802.2 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.0154 | 0.0161 | 0.0167 | 0.0231 | 60772.4 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0155 | 0.0164 | 0.0185 | 0.0292 | 60209.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 12.052 | 13.785 | 13.972 | 17.851 | 79.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 72.725 | 208.853 | 289.008 | 454.955 | 74.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 14.094 | 1012.934 | 2013.960 | 4363.057 | 70.2 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 120 | 16.968 | 18.193 | 18.715 | 19.823 | 20.917 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 13.877 | 18.247 | 19.870 | 29.545 | 30.553 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 14.050 | 16.875 | 17.875 | 21.165 | 68.5 |
| 8 | 120 | 116.067 | 198.465 | 3865.756 | 4006.954 | 21.2 |
| 32 | 320 | 417.897 | 536.982 | 594.426 | 663.963 | 75.1 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 13.933 | 17.905 | 18.927 | 14.054 | 69.8 | 0 |
| 8 | 64 | 98.884 | 142.795 | 165.006 | 99.009 | 76.8 | 0 |
| 32 | 160 | 462.409 | 714.064 | 912.539 | 462.467 | 65.7 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
