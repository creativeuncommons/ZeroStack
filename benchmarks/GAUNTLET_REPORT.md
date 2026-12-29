# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-29T06:12:43.189110+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `6c7f88c` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `310.72 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `182.59s`) | **PASS** | `2520` turns (`13.8 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1888.147 ms` vs ZeroStack=`2789.326 ms` (`+47.73%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `17/17` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.47 | 14 | 16512 | 1 |
| 15.1 | 40.85 | 83 | 11731720 | 65 |
| 30.3 | 40.97 | 84 | 42837720 | 65 |
| 45.5 | 40.97 | 83 | 74652360 | 65 |
| 60.6 | 40.97 | 83 | 104913760 | 65 |
| 75.8 | 40.97 | 83 | 45247984 | 97 |
| 91.0 | 40.97 | 83 | 76967888 | 97 |
| 106.2 | 41.1 | 83 | 107225144 | 97 |
| 121.5 | 41.1 | 83 | 47229640 | 124 |
| 137.1 | 41.1 | 83 | 74953248 | 129 |
| 152.7 | 41.22 | 84 | 106392968 | 129 |
| 168.3 | 41.22 | 83 | 132439544 | 129 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1888.147` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1420.504` | `-467.643 ms (-24.77%)` | **PASS** |
| `HyperGate_standalone` | `3545.709` | `+1657.562 ms (+87.79%)` | **PASS** |
| `ZeroLeak_standalone` | `695.898` | `-1192.249 ms (-63.14%)` | **PASS** |
| `ZeroLoop_standalone` | `6321.391` | `+4433.244 ms (+234.79%)` | **PASS** |
| `AgentTrace_standalone` | `2834.194` | `+946.047 ms (+50.1%)` | **PASS** |
| `ZeroGuard_standalone` | `1702.511` | `-185.636 ms (-9.83%)` | **PASS** |
| `ZeroStack_full` | `2789.326` | `+901.179 ms (+47.73%)` | **PASS** |
