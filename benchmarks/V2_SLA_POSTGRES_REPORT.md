# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T02:29:30Z`
- **Git Commit:** `2cd6476` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.739 | 1.948 | 2.163 | 13.043 | 16.558 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0362 | 0.0406 | 0.0474 | 0.0694 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0035 | 0.0037 | 0.0046 | 0.0186 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0076 | 0.0079 | 0.0080 | 0.0189 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1949 | 0.2320 | 0.2587 | 0.3684 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 8.565 | 9.239 | 9.399 | 13.992 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 3.073 | 3.409 | 3.549 | 5.099 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0386 | 0.0484 | 0.0549 | 0.0802 | 19799.3 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0390 | 0.0541 | 0.0669 | 0.0840 | 22702.3 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0393 | 0.0548 | 0.0705 | 0.0883 | 22478.9 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 8.796 | 10.236 | 10.275 | 10.876 | 111.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 66.455 | 72.382 | 73.359 | 74.039 | 148.6 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 148.541 | 269.522 | 279.373 | 283.789 | 191.6 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 7.264 | 7.886 | 8.366 | 9.890 | 134.6 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 38.569 | 88.682 | 133.796 | 236.907 | 147.2 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 149.528 | 414.571 | 529.413 | 699.043 | 154.6 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 184.072 | 553.243 | 794.577 | 7235.439 | 123.8 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 68.033 | 226.877 | 277.710 | 462.807 | 146.3 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 9.077 | 12.326 | 12.702 | 14.384 | 15.700 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 7.202 | 8.082 | 8.286 | 13.933 | 14.710 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 7.376 | 8.181 | 8.584 | 9.238 | 132.9 |
| 8 | 120 | 56.821 | 81.673 | 92.771 | 107.863 | 130.9 |
| 32 | 320 | 230.020 | 347.490 | 389.394 | 458.374 | 127.5 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 8.942 | 12.951 | 13.248 | 9.376 | 105.1 | 0 |
| 8 | 64 | 51.840 | 83.112 | 90.202 | 52.325 | 144.4 | 0 |
| 32 | 160 | 166.810 | 316.989 | 415.268 | 166.960 | 145.2 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
