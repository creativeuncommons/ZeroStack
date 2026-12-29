# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-29T03:40:37.576109+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `59fd4ad` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `312.47 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `181.41s`) | **PASS** | `2618` turns (`14.4 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1905.81 ms` vs ZeroStack=`2890.929 ms` (`+51.69%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `16/16` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.17 | 18 | 16512 | 1 |
| 15.1 | 40.8 | 83 | 14026560 | 65 |
| 30.3 | 40.8 | 83 | 45400360 | 65 |
| 45.6 | 40.92 | 83 | 77515760 | 65 |
| 60.8 | 40.92 | 83 | 86464272 | 70 |
| 76.2 | 40.92 | 83 | 48795272 | 97 |
| 91.5 | 40.92 | 83 | 81792352 | 97 |
| 106.9 | 40.92 | 83 | 111744720 | 97 |
| 122.4 | 41.05 | 83 | 54522136 | 129 |
| 138.0 | 41.05 | 83 | 88038336 | 129 |
| 153.5 | 41.05 | 84 | 121154896 | 129 |
| 168.8 | 41.17 | 83 | 62383032 | 156 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1905.81` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1416.128` | `-489.682 ms (-25.69%)` | **PASS** |
| `HyperGate_standalone` | `3518.0` | `+1612.19 ms (+84.59%)` | **PASS** |
| `ZeroLeak_standalone` | `714.766` | `-1191.044 ms (-62.5%)` | **PASS** |
| `ZeroLoop_standalone` | `9176.564` | `+7270.754 ms (+381.5%)` | **PASS** |
| `AgentTrace_standalone` | `2958.987` | `+1053.177 ms (+55.26%)` | **PASS** |
| `ZeroGuard_standalone` | `1743.266` | `-162.544 ms (-8.53%)` | **PASS** |
| `ZeroStack_full` | `2890.929` | `+985.119 ms (+51.69%)` | **PASS** |
