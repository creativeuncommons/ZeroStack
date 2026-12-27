# ZeroStack v2.0.0 — 3-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-27T16:20:06Z`
- **Host:** `Darwin arm64` | Python `3.12.2` | SQLite `3.45.1` | CPUs: `12`
- **Runtime Dependencies:** `0` (100% Python Standard Library)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 0.585 | 1.118 | 1.694 | 2.099 | PASS |

## Tier 2 — v2.0 Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | p50 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 0.0141 | 0.0152 | 0.0294 |
| `KillswitchClient.check` | Local (in-memory) | 0.0016 | 0.0017 | 0.0020 |
| `verify_webhook_signature` | Local (in-memory) | 0.0029 | 0.0030 | 0.0033 |
| `ThreeRepMasker.mask` | Local (in-memory) | 0.0727 | 0.1474 | 0.2882 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 12.018 | 14.917 | 15.854 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 4.076 | 5.136 | 6.950 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` workers)

| Workload | Workers | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 0.0152 | 0.0604 | 0.0866 | 34600.8 | 0 |
| Local Enforcement (SQL+KS) | 8 | 0.0147 | 0.0191 | 0.0549 | 58942.7 | 0 |
| Local Enforcement (SQL+KS) | 32 | 0.0145 | 0.0181 | 0.0508 | 60141.4 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 12.054 | 12.991 | 13.944 | 80.6 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 12.071 | 352.147 | 836.963 | 81.3 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 12.052 | 1745.844 | 4794.799 | 81.2 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL). Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend` rather than shared SQLite files.
