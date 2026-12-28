# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-28T21:35:32Z`
- **Git Commit:** `66492f6` (`dirty=False`) | **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.494 | 0.546 | 0.572 | 1.349 | 1.899 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0144 | 0.0153 | 0.0162 | 0.0194 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0015 | 0.0015 | 0.0016 | 0.0017 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0028 | 0.0030 | 0.0030 | 0.0036 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0668 | 0.0706 | 0.0738 | 0.0810 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 14.915 | 16.087 | 16.989 | 17.899 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 5.164 | 6.136 | 6.153 | 6.255 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 128 | 0.0357 | 0.0363 | 0.0445 | 0.0591 | 21712.9 | 0 |
| Local Enforcement (SQL+KS) | 8 | 1024 | 0.0263 | 0.0357 | 0.0360 | 0.0375 | 35679.8 | 0 |
| Local Enforcement (SQL+KS) | 32 | 4096 | 0.0216 | 0.3224 | 0.3403 | 0.3546 | 48511.2 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 32 | 13.199 | 15.049 | 16.166 | 22.793 | 72.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 256 | 15.136 | 243.855 | 352.983 | 726.012 | 69.8 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 1024 | 16.096 | 937.872 | 1343.990 | 3000.772 | 70.8 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 120 | 18.090 | 23.267 | 24.012 | 25.843 | 25.912 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 21.608 | 22.893 | 23.260 | 24.907 | 35.674 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 22.640 | 24.822 | 25.239 | 26.303 | 45.5 |
| 8 | 120 | 146.583 | 195.083 | 205.553 | 218.057 | 53.7 |
| 32 | 320 | 584.880 | 759.742 | 850.239 | 985.137 | 52.9 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 16.947 | 21.936 | 27.680 | 17.069 | 58.0 | 0 |
| 8 | 64 | 153.838 | 203.872 | 246.655 | 154.006 | 50.9 | 0 |
| 32 | 160 | 620.743 | 836.641 | 954.502 | 620.852 | 50.5 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
