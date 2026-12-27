# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-27T16:17:13.762944+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v0.1.0 (Rust Native Runtime, Apache-2.0)` | **Elapsed:** `158.46 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `33.05s`) | **PASS** | `348` turns (`10.5 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`3180.831 ms` vs ZeroStack=`4117.934 ms` (`+29.46%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `10/10` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 39.52 | 12 | 16512 | 1 |
| 15.3 | 40.27 | 83 | 14220200 | 65 |
| 30.5 | 40.39 | 83 | 44934736 | 65 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `3180.831` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1320.886` | `+0.0 ms (+0.0%)` | **PASS** |
| `HyperGate_standalone` | `2910.521` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroLeak_standalone` | `700.8` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroLoop_standalone` | `7943.411` | `+4762.58 ms (+149.73%)` | **PASS** |
| `AgentTrace_standalone` | `2956.011` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroGuard_standalone` | `1668.495` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroStack_full` | `4117.934` | `+937.103 ms (+29.46%)` | **PASS** |
