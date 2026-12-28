# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-28T08:03:02.483099+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `d22564c` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `154.68 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `32.16s`) | **PASS** | `360` turns (`11.2 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`3092.305 ms` vs ZeroStack=`3884.511 ms` (`+25.62%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `11/11` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.21 | 18 | 16512 | 1 |
| 15.2 | 40.59 | 83 | 16412040 | 65 |
| 30.4 | 40.71 | 83 | 49227840 | 65 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `3092.305` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1338.505` | `+0.0 ms (+0.0%)` | **PASS** |
| `HyperGate_standalone` | `2871.193` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroLeak_standalone` | `652.131` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroLoop_standalone` | `7931.466` | `+4839.161 ms (+156.49%)` | **PASS** |
| `AgentTrace_standalone` | `2848.574` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroGuard_standalone` | `1566.838` | `+0.0 ms (+0.0%)` | **PASS** |
| `ZeroStack_full` | `3884.511` | `+792.206 ms (+25.62%)` | **PASS** |
