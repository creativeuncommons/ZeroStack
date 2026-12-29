# ZeroStack v2.1.0 — 4-Tier Enterprise SLA Benchmark Report

- **Generated (UTC):** `2026-12-29T06:45:14Z`
- **Git Commit:** `4a97fd8` (`dirty=False`) | **Host:** `Linux x86_64` | Python `3.13.18` | SQLite `3.45.1` | CPUs: `2`
- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)

## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)

| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Composite 6-Engine Turn (500 tools) | 400 | 1.625 | 1.899 | 2.178 | 12.917 | 14.134 | PASS |

## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)

| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `validate_readonly_sql` | Local (in-memory) | 1000 | 0.0337 | 0.0396 | 0.0423 | 0.0590 |
| `KillswitchClient.check` | Local (in-memory) | 1000 | 0.0034 | 0.0037 | 0.0038 | 0.0097 |
| `verify_webhook_signature` | Local (in-memory) | 1000 | 0.0067 | 0.0072 | 0.0073 | 0.0138 |
| `ThreeRepMasker.mask` | Local (in-memory) | 1000 | 0.1829 | 0.2100 | 0.2262 | 0.2586 |
| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | 100 | 7.071 | 7.607 | 7.676 | 8.397 |
| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | 100 | 2.611 | 2.902 | 3.253 | 4.152 |

## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)

| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local Enforcement (SQL+KS) | 1 | 100 | 0.0365 | 0.0494 | 0.0707 | 0.0796 | 20220.8 | 0 |
| Local Enforcement (SQL+KS) | 8 | 800 | 0.0363 | 0.0410 | 0.0557 | 0.0745 | 24651.2 | 0 |
| Local Enforcement (SQL+KS) | 32 | 3200 | 0.0366 | 0.6094 | 0.6353 | 0.7084 | 19631.7 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 1 | 25 | 7.229 | 7.421 | 7.446 | 7.531 | 139.1 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 8 | 200 | 56.588 | 59.598 | 60.795 | 70.500 | 170.5 | 0 |
| SQLite WAL Budget (3 TX/op, coord) | 32 | 800 | 130.377 | 236.486 | 270.995 | 306.908 | 208.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 1 | 25 | 7.728 | 8.439 | 9.406 | 13.958 | 125.9 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 8 | 200 | 25.309 | 72.269 | 101.405 | 146.266 | 195.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 32 | 800 | 127.408 | 349.559 | 453.725 | 614.743 | 174.7 | 0 |
| Pooled PostgreSQL Budget (3 TX/op) | 64 | 1600 | 160.817 | 445.901 | 606.075 | 5521.347 | 151.5 | 0 |
| Pooled PG Multi-Instance (2×16 pools) | 16 | 192 | 47.976 | 195.486 | 279.449 | 379.568 | 172.7 | 0 |
| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | 1 | - | - | - | - | - | 0 |

## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT

| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | 200 | 7.524 | 10.971 | 11.309 | 13.034 | 20.016 |
| Streaming Chunked SSE TTFT (first chunk received) | 120 | 6.664 | 7.511 | 8.003 | 10.479 | 12.260 |

### Tier 4 Concurrent HTTP POST Capacity

| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100 | 7.446 | 7.864 | 8.432 | 10.724 | 132.4 |
| 8 | 120 | 47.544 | 61.507 | 74.396 | 80.347 | 160.8 |
| 32 | 320 | 206.541 | 309.894 | 347.495 | 401.894 | 139.9 |

### Tier 4 Concurrent Authenticated Chunked SSE Capacity

| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20 | 7.099 | 10.155 | 17.604 | 7.172 | 125.3 | 0 |
| 8 | 64 | 53.813 | 88.083 | 106.390 | 53.933 | 138.3 | 0 |
| 32 | 160 | 187.774 | 449.691 | 474.380 | 187.960 | 130.4 | 0 |

> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.
