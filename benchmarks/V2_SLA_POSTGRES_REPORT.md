# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-28T16:30:17Z`
- **Git Commit:** `83ac234` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.978 | 2.288 | 3.105 | 13.706 | 18.161 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0675 | 0.0778 | 0.0829 | 0.1112 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0060 | 0.0064 | 0.0071 | 0.0138 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0125 | 0.0133 | 0.0136 | 0.0235 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.3403 | 0.3829 | 0.3980 | 0.4269 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 8.025 | 10.825 | 12.458 | 14.815 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.920 | 4.294 | 5.164 | 6.605 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0367 | 0.0408 | 0.0599 | 0.0811 | 20312.1 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0367 | 0.0424 | 0.0553 | 0.0813 | 24105.4 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0375 | 0.0647 | 0.0718 | 0.0915 | 21635.0 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 8.424 | 8.919 | 9.021 | 9.769 | 118.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 64.103 | 68.526 | 69.676 | 72.079 | 153.8 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 139.425 | 250.076 | 268.767 | 279.504 | 205.2 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 8.060 | 8.601 | 8.669 | 9.326 | 122.8 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 30.073 | 85.838 | 113.120 | 174.128 | 180.4 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 179.762 | 492.877 | 661.168 | 921.375 | 121.9 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 142.468 | 407.515 | 567.584 | 4953.491 | 165.3 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 12.549 | 15.019 | 17.562 | 22.787 | 25.742 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 8.343 | 11.980 | 13.740 | 16.686 | 20.979 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 15 | 11.627 | 16.547 | 16.547 | 17.972 | 81.7 |
| 8 | 120 | 57.453 | 78.746 | 90.700 | 114.443 | 131.6 |
| 32 | 320 | 184.632 | 283.359 | 319.988 | 1295.816 | 133.3 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
