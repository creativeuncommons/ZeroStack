# ZeroStack 7-Axis Intensified Gauntlet Report

> Generated automatically at `2026-12-28T22:23:01.014038+00:00` | Mode: **`live_colab_t4`**

## Host & Provenance
- **Git Commit:** `7dfffb9` (`dirty=False`) | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **LLM Model:** `qwen2.5:3b` | **GPU:** `Tesla T4, 15360 MiB`
- **Python:** `3.13.18` | **Rust `zeroguard`:** `ZeroGuard v2.1.0 (Rust Native Runtime, MIT OR Apache-2.0)` | **Elapsed:** `308.49 s`

## Axis Summary
| Axis | Description | Status | Key Verified Metric |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Multi-Process Sustained Soak (`32` procs, `182.66s`) | **PASS** | `2546` turns (`13.9 t/s`), `0` errs, `0` disk leaks |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `0` ledger dups |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` leaks (`73.3%` survival); ZeroGuard `15/15` (`0` Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Pruning, Tokens & Breaker | **PASS** | `94.7%` token savings, `100.0%` BM25 recall, `70.0%` LLM tool choice, 429=`True` |
| **Axis 5** | Standalone vs Full ZeroStack (`8` tenants) | **PASS** | Baseline LLM p50=`1824.902 ms` vs ZeroStack=`2810.021 ms` (`+53.98%`) |
| **Axis 6** | Multi-Process PostgreSQL Adapters (`real_postgresql`) | **PASS** | `16/16` loops verified, `240/240` spans persisted |
| **Axis 7** | v2.0 Security & Multi-DB Vulnerability Gauntlet | **PASS** | `13/13` batteries, SQLi `93/93`, BudgetRace `PASS`, KS `7/7` |

## Axis 1 Time-Series Telemetry (RSS, FDs & WAL)
| Elapsed (s) | RSS (MB) | Open FDs | WAL Size (bytes) | DB Files |
| :---: | :---: | :---: | :---: | :---: |
| 0.0 | 40.38 | 12 | 16512 | 1 |
| 15.3 | 40.88 | 83 | 14343800 | 65 |
| 30.4 | 41.01 | 83 | 44765880 | 65 |
| 45.5 | 41.01 | 83 | 76588760 | 65 |
| 60.6 | 41.01 | 83 | 99467088 | 67 |
| 75.8 | 41.13 | 83 | 45466312 | 97 |
| 91.0 | 41.13 | 83 | 77635272 | 97 |
| 106.2 | 41.13 | 83 | 109515832 | 97 |
| 121.5 | 41.13 | 83 | 53871240 | 129 |
| 136.9 | 41.13 | 83 | 84433400 | 129 |
| 152.2 | 41.13 | 83 | 113001480 | 129 |
| 167.5 | 41.38 | 83 | 141520088 | 129 |

## Axis 5 Standalone Pillar vs Full ZeroStack Comparison (`8` Concurrent Tenants)
| Target | p50 Latency (ms) | Delta vs Raw LLM | Status |
| :--- | :---: | :---: | :---: |
| **Raw LLM Baseline** | `1824.902` | `0.0 ms (0.0%)` | **BASELINE** |
| `ZeroMCP_standalone` | `1373.128` | `-451.774 ms (-24.76%)` | **PASS** |
| `HyperGate_standalone` | `3438.402` | `+1613.5 ms (+88.42%)` | **PASS** |
| `ZeroLeak_standalone` | `686.763` | `-1138.139 ms (-62.37%)` | **PASS** |
| `ZeroLoop_standalone` | `7752.97` | `+5928.068 ms (+324.84%)` | **PASS** |
| `AgentTrace_standalone` | `3066.209` | `+1241.307 ms (+68.02%)` | **PASS** |
| `ZeroGuard_standalone` | `1652.665` | `-172.237 ms (-9.44%)` | **PASS** |
| `ZeroStack_full` | `2810.021` | `+985.119 ms (+53.98%)` | **PASS** |
