# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-28T16:33:03.095082+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `83ac234` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `165.66 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `46.82s`) | **PASS** | `584` turns (`12.5 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1813.31 ms` vs ZeroStack=`3030.621 ms` (`+67.13%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `11/11` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.29 | 14 | 16512 | 1 |
| 15.1 | 40.66 | 83 | 14471520 | 65 |
| 30.3 | 40.79 | 83 | 46994800 | 65 |
| 45.4 | 40.79 | 83 | 72233792 | 65 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1813.31` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1264.172` | `-549.138 ms (-30.28%)` | **PASS** |
| `HyperGate_standalone` | `3370.987` | `+1557.677 ms (+85.9%)` | **PASS** |
| `ZeroLeak_standalone` | `683.278` | `-1130.032 ms (-62.32%)` | **PASS** |
| `ZeroLoop_standalone` | `8979.429` | `+7166.119 ms (+395.2%)` | **PASS** |
| `AgentTrace_standalone` | `3019.812` | `+1206.502 ms (+66.54%)` | **PASS** |
| `ZeroGuard_standalone` | `1669.11` | `-144.2 ms (-7.95%)` | **PASS** |
| `ZeroStack_full` | `3030.621` | `+1217.311 ms (+67.13%)` | **PASS** |
