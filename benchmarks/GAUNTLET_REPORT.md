# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-28T21:34:24.862746+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `66492f6` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `303.11 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `181.37s`) | **PASS** | `2737` turns (`15.1 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1729.677 ms` vs ZeroStack=`2635.893 ms` (`+52.39%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `12/12` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 39.9 | 12 | 16512 | 1 |
| 15.2 | 40.78 | 83 | 15324360 | 65 |
| 30.3 | 40.9 | 83 | 48519200 | 65 |
| 45.5 | 40.9 | 83 | 83518600 | 65 |
| 60.9 | 40.9 | 83 | 29830912 | 96 |
| 76.2 | 41.03 | 83 | 62992856 | 97 |
| 91.4 | 41.03 | 83 | 96476096 | 97 |
| 106.6 | 41.03 | 83 | 123676272 | 97 |
| 121.9 | 41.03 | 83 | 73630792 | 129 |
| 137.3 | 41.15 | 84 | 107122272 | 129 |
| 152.6 | 41.15 | 83 | 141676712 | 129 |
| 168.0 | 41.15 | 83 | 78047464 | 161 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1729.677` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1289.937` | `-439.74 ms (-25.42%)` | **PASS** |
| `HyperGate_standalone` | `3162.102` | `+1432.425 ms (+82.81%)` | **PASS** |
| `ZeroLeak_standalone` | `588.907` | `-1140.77 ms (-65.95%)` | **PASS** |
| `ZeroLoop_standalone` | `7195.42` | `+5465.743 ms (+316.0%)` | **PASS** |
| `AgentTrace_standalone` | `2784.942` | `+1055.265 ms (+61.01%)` | **PASS** |
| `ZeroGuard_standalone` | `1503.179` | `-226.498 ms (-13.09%)` | **PASS** |
| `ZeroStack_full` | `2635.893` | `+906.216 ms (+52.39%)` | **PASS** |
