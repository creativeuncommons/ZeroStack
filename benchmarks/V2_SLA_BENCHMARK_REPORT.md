# ZeroStack v2.0.0 — 3-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-27T13:47:51Z`
- **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 0.542 | 0.813 | 1.528 | 3.052 | PASS |

## Tier 2 — v2.0 Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | p50 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 0.0144 | 0.0152 | 0.0352 |
| `KillswitchClient.check` | Local (in-memory) | 0.0015 | 0.0016 | 0.0018 |
| `verify_webhook_signature` | Local (in-memory) | 0.0029 | 0.0031 | 0.0037 |
| `ThreeRepMasker.mask` | Local (in-memory) | 0.0715 | 0.0997 | 0.1796 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 11.973 | 14.966 | 15.104 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 4.102 | 5.119 | 5.152 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` workers)

| Workload | Workers | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 0.0224 | 0.0274 | 0.0326 | 26334.2 | 0 |
| Local Enforcement (SQL+KS) | 8 | 0.0205 | 0.0257 | 0.0456 | 44125.4 | 0 |
| Local Enforcement (SQL+KS) | 32 | 0.0164 | 0.0195 | 0.0357 | 54446.3 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 12.063 | 13.917 | 14.901 | 80.3 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 12.918 | 450.450 | 661.445 | 78.8 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 12.411 | 1727.935 | 3992.016 | 72.3 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL). Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend` rather than shared SQLite files.
