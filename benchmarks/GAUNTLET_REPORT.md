# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-29T01:25:20.630610+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `60ada90` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `311.34 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `181.8s`) | **PASS** | `2469` turns (`13.6 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1836.221 ms` vs ZeroStack=`2777.197 ms` (`+51.25%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `14/14` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.42 | 14 | 16512 | 1 |
| 15.1 | 40.92 | 83 | 9968360 | 65 |
| 30.4 | 40.92 | 83 | 38867912 | 65 |
| 45.7 | 40.92 | 83 | 70664200 | 65 |
| 61.0 | 40.92 | 83 | 102042120 | 65 |
| 76.3 | 41.05 | 84 | 44106744 | 97 |
| 91.6 | 41.05 | 83 | 74870808 | 97 |
| 107.0 | 41.05 | 83 | 105869664 | 97 |
| 122.5 | 41.05 | 83 | 44844160 | 125 |
| 137.8 | 41.05 | 83 | 76185128 | 129 |
| 153.1 | 41.17 | 83 | 105874224 | 129 |
| 168.4 | 41.17 | 83 | 136913928 | 129 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1836.221` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1314.279` | `-521.942 ms (-28.42%)` | **PASS** |
| `HyperGate_standalone` | `3283.256` | `+1447.035 ms (+78.81%)` | **PASS** |
| `ZeroLeak_standalone` | `621.53` | `-1214.691 ms (-66.15%)` | **PASS** |
| `ZeroLoop_standalone` | `8296.549` | `+6460.328 ms (+351.83%)` | **PASS** |
| `AgentTrace_standalone` | `2593.16` | `+756.939 ms (+41.22%)` | **PASS** |
| `ZeroGuard_standalone` | `1538.443` | `-297.778 ms (-16.22%)` | **PASS** |
| `ZeroStack_full` | `2777.197` | `+940.976 ms (+51.25%)` | **PASS** |
