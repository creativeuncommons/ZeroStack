# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-28T07:52:58Z`
- **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 0.528 | 0.673 | 0.765 | 1.638 | 2.465 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0149 | 0.0155 | 0.0187 | 0.0246 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0015 | 0.0016 | 0.0016 | 0.0017 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0028 | 0.0030 | 0.0032 | 0.0077 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.0712 | 0.0815 | 0.0866 | 0.1239 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 12.011 | 13.941 | 13.973 | 14.965 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 4.134 | 5.089 | 5.143 | 5.189 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0220 | 0.0231 | 0.0258 | 0.0494 | 31879.3 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0201 | 0.0221 | 0.0226 | 0.0331 | 45744.6 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0160 | 0.0183 | 0.0192 | 0.0271 | 53202.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 13.904 | 15.074 | 15.085 | 15.942 | 72.9 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 13.002 | 246.743 | 506.126 | 816.023 | 78.2 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 12.093 | 1158.706 | 1936.009 | 3687.980 | 80.5 | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 120 | 18.712 | 20.992 | 21.964 | 22.210 | 26.078 |
| Streaming Chunked SSE TTFT (first chunk received) | 60 | 17.114 | 18.073 | 18.206 | 24.883 | 25.924 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
