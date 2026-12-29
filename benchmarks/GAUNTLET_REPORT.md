# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-29T02:34:43.899701+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `2cd6476` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `313.24 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `181.53s`) | **PASS** | `2593` turns (`14.3 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1878.974 ms` vs ZeroStack=`2817.961 ms` (`+49.97%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `15/15` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.42 | 18 | 16512 | 1 |
| 15.2 | 40.79 | 83 | 14368520 | 65 |
| 30.2 | 40.92 | 83 | 45449800 | 65 |
| 45.4 | 41.04 | 83 | 79901240 | 65 |
| 60.7 | 41.04 | 83 | 48308728 | 78 |
| 76.0 | 41.04 | 83 | 51654552 | 97 |
| 91.4 | 41.04 | 83 | 85166632 | 97 |
| 106.6 | 41.04 | 84 | 116779392 | 97 |
| 121.9 | 41.04 | 83 | 51555704 | 129 |
| 137.1 | 41.17 | 83 | 82880064 | 129 |
| 152.3 | 41.17 | 83 | 113845984 | 129 |
| 167.6 | 41.17 | 83 | 72353176 | 143 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1878.974` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1327.119` | `-551.855 ms (-29.37%)` | **PASS** |
| `HyperGate_standalone` | `3305.593` | `+1426.619 ms (+75.93%)` | **PASS** |
| `ZeroLeak_standalone` | `621.019` | `-1257.955 ms (-66.95%)` | **PASS** |
| `ZeroLoop_standalone` | `6500.115` | `+4621.141 ms (+245.94%)` | **PASS** |
| `AgentTrace_standalone` | `2706.594` | `+827.62 ms (+44.05%)` | **PASS** |
| `ZeroGuard_standalone` | `1596.443` | `-282.531 ms (-15.04%)` | **PASS** |
| `ZeroStack_full` | `2817.961` | `+938.987 ms (+49.97%)` | **PASS** |
