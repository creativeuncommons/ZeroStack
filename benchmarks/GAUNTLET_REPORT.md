# ZeroStack 6-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-04T00:28:02.208192+00:00` | Mode: **`live_colab_l4`**

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `12` CPUs)
- **LLM Model:** `qwen2.5:7b` | **GPU:** `NVIDIA L4, 23034 MiB`
- **Python:** `3.13.16` | **Rust `zeroguard`:** `ZeroGuard v0.1.0 (Rust Native Runtime, Apache-2.0)` | **Elapsed:** `333.62 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `181.17s`) | **PASS** | `20684` turns (`114.2 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`80.0%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `50.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`3513.519 ms` vs ZeroStack=`3045.119 ms` (`+0.0%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 36.98 | 14 | 16512 | 1 |
| 15.1 | 37.1 | 83 | 74635848 | 115 |
| 30.2 | 37.48 | 83 | 94971784 | 188 |
| 45.3 | 37.73 | 83 | 132756720 | 253 |
| 60.4 | 37.85 | 84 | 152779920 | 327 |
| 75.7 | 37.98 | 83 | 169263944 | 398 |
| 90.8 | 38.23 | 83 | 181595200 | 470 |
| 106.1 | 38.35 | 83 | 185624528 | 539 |
| 121.3 | 38.48 | 83 | 188195496 | 608 |
| 136.5 | 38.6 | 83 | 192896360 | 678 |
| 151.8 | 38.73 | 83 | 186283792 | 748 |
| 167.1 | 38.85 | 83 | 190729240 | 818 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `3513.519` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1020.116` | `+0.0 ms (+0.0%)` | **PASS** |
| `HyperGate_standalone` | `3434.04` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroLeak_standalone` | `455.086` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroLoop_standalone` | `221.23` | `+0.0 ms (+0.0%)` | **PASS** |
| `AgentTrace_standalone` | `6978.23` | `+3464.711 ms (+98.61%)` | **PASS** |
| `ZeroGuard_standalone` | `1187.832` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroStack_full` | `3045.119` | `+0.0 ms (+0.0%)` | **PASS** |
