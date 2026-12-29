# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-29T06:50:15.686115+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `4a97fd8` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `301.15 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `181.76s`) | **PASS** | `2873` turns (`15.8 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1811.489 ms` vs ZeroStack=`2665.955 ms` (`+47.17%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `18/18` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.3 | 14 | 16512 | 1 |
| 15.1 | 40.68 | 83 | 16733400 | 65 |
| 30.3 | 40.93 | 83 | 51728680 | 65 |
| 45.5 | 40.93 | 83 | 86324320 | 65 |
| 60.9 | 40.93 | 83 | 24429560 | 97 |
| 76.2 | 40.93 | 83 | 60524880 | 97 |
| 91.6 | 40.93 | 83 | 96949800 | 97 |
| 107.2 | 40.93 | 83 | 34478208 | 128 |
| 122.8 | 40.93 | 83 | 69926720 | 129 |
| 138.3 | 41.05 | 83 | 104402880 | 129 |
| 153.7 | 41.18 | 83 | 51818936 | 147 |
| 169.3 | 41.18 | 83 | 74627640 | 161 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1811.489` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1267.714` | `-543.775 ms (-30.02%)` | **PASS** |
| `HyperGate_standalone` | `3138.221` | `+1326.732 ms (+73.24%)` | **PASS** |
| `ZeroLeak_standalone` | `592.746` | `-1218.743 ms (-67.28%)` | **PASS** |
| `ZeroLoop_standalone` | `7476.848` | `+5665.359 ms (+312.75%)` | **PASS** |
| `AgentTrace_standalone` | `2688.291` | `+876.802 ms (+48.4%)` | **PASS** |
| `ZeroGuard_standalone` | `1490.954` | `-320.535 ms (-17.69%)` | **PASS** |
| `ZeroStack_full` | `2665.955` | `+854.466 ms (+47.17%)` | **PASS** |
