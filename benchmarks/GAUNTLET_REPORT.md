# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-29T14:19:04.843168+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `dd0e100` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `310.24 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `181.39s`) | **PASS** | `2705` turns (`14.9 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1980.578 ms` vs ZeroStack=`3174.417 ms` (`+60.28%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `19/19` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.32 | 14 | 16512 | 1 |
| 15.2 | 40.82 | 83 | 14187240 | 65 |
| 30.4 | 40.82 | 83 | 47266720 | 65 |
| 45.6 | 40.82 | 83 | 81854120 | 65 |
| 60.9 | 40.82 | 83 | 18364728 | 91 |
| 76.3 | 40.94 | 83 | 52643320 | 97 |
| 91.7 | 40.94 | 84 | 87103000 | 97 |
| 107.1 | 40.94 | 83 | 105160832 | 98 |
| 122.4 | 40.94 | 83 | 57488472 | 129 |
| 137.8 | 40.94 | 83 | 90366072 | 129 |
| 153.1 | 41.07 | 83 | 123066512 | 129 |
| 168.5 | 41.07 | 83 | 56170072 | 161 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1980.578` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1386.439` | `-594.139 ms (-30.0%)` | **PASS** |
| `HyperGate_standalone` | `3421.583` | `+1441.005 ms (+72.76%)` | **PASS** |
| `ZeroLeak_standalone` | `660.126` | `-1320.452 ms (-66.67%)` | **PASS** |
| `ZeroLoop_standalone` | `6558.37` | `+4577.792 ms (+231.13%)` | **PASS** |
| `AgentTrace_standalone` | `2920.47` | `+939.892 ms (+47.46%)` | **PASS** |
| `ZeroGuard_standalone` | `1657.909` | `-322.669 ms (-16.29%)` | **PASS** |
| `ZeroStack_full` | `3174.417` | `+1193.839 ms (+60.28%)` | **PASS** |
