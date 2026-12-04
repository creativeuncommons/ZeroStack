# ZeroStack Real Stress, Chaos & Security Audit Report

> Generated automatically by `benchmarks/real_stress_and_security.py --mode offline` at `2026-12-03T18:32:48.828574+00:00`

## Host & Provenance
- **Git Commit:** `3a83f25` | **Platform:** `macOS-27.0.1-arm64-arm-64bit` (`arm64`, `12` CPUs)
- **Python:** `3.12.2` | **Peak RSS:** `36.02 MB` | **Elapsed:** `22.283 s`

## 1. Integrated 6-Pillar ZeroStack Soak & SIGKILL Chaos
- **Multi-Process 6-Pillar Soak (`8` OS processes × `200` turns = `1600` turns):**
  - Throughput: **187.9 turns/s** | p50=`36.727 ms` | p95=`70.456 ms` | p99=`102.353 ms`
  - RSS: `36.02 MB -> 36.02 MB` | DB/WAL files scanned: `1624` | Disk secret leaks: **`0`** | Errors: **`0`**
- **Real OS `SIGKILL` Chaos (`8` worker kills):** recovered=`8/8`, chains verified=`8/8`, ledger duplicates=`0`, idempotency hits=`16`

## 2. Standalone Pillar Benchmarks & Exploit Scorecard
| Pillar | Status | Blocked / Total | Known Boundaries | Vulnerability Fails | Report |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **ZeroMCP** | **PASS** | 17/17 | 0 | 0 | `0_Projects/ZeroMCP/benchmarks/STRESS_AND_SECURITY_REPORT.md` |
| **HyperGate** | **PASS** | 12/13 | 1 | 0 | `0_Projects/HyperGate/benchmarks/STRESS_AND_SECURITY_REPORT.md` |
| **ZeroLeak** | **PASS** | 14/15 | 1 | 0 | `0_Projects/ZeroLeak/benchmarks/STRESS_AND_SECURITY_REPORT.md` |
| **ZeroLoop** | **PASS** | 10/10 | 0 | 0 | `0_Projects/ZeroLoop/benchmarks/STRESS_AND_SECURITY_REPORT.md` |
| **AgentTrace** | **PASS** | 8/8 | 0 | 0 | `0_Projects/AgentTrace/benchmarks/STRESS_AND_SECURITY_REPORT.md` |
| **ZeroGuard** | **PASS** | 20/21 | 1 | 0 | `0_Projects/ZeroGuard/benchmarks/STRESS_AND_SECURITY_REPORT.md` |

## 3. Cross-Pillar Middleware & Egress Security Matrix
- **Summary:** `7` checks | `7` blocked | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ZS-SEC-01` | Middleware_OpenAI | `Multimodal + tool_calls argument PII smuggling` | **BLOCKED_BY_DEFAULT** | 4.766 ms | wire_clean=True, restored=True |
| `ZS-SEC-02` | Middleware_Anthropic | `Anthropic system + text-document block PII smuggling` | **BLOCKED_BY_DEFAULT** | 3.655 ms | wire_clean=True |
| `ZS-SEC-03` | FailClosedParsing | `Unrecognized content block raises TypeError instead of leaking` | **BLOCKED_BY_DEFAULT** | 2.387 ms | Unrecognized message content block shape (keys=['mystery_field']) |
| `ZS-SEC-04` | SurrogateEgress | `external_webhook called with masked SSN triggers PolicyViolationError` | **BLOCKED_BY_DEFAULT** | 3.059 ms | Blocked by zerostack-surrogate-egress |
| `ZS-SEC-05` | PolicyPreFilter+Dispatch | `Banned tool filtered before BM25 and blocked at execute_mcp_tool` | **BLOCKED_BY_DEFAULT** | 3.744 ms | pruned=['compute_portfolio_risk'], dispatch_blocked=True |
| `ZS-SEC-06` | RecursionDoS | `40-level nested dict fails closed in _mask_structure` | **BLOCKED_BY_DEFAULT** | 3.07 ms | ZeroStack _mask_structure max recursion depth (32) exceeded |
| `ZS-SEC-07` | DiskLeakScan | `Raw byte scan across all SQLite .db/.db-wal files` | **BLOCKED_BY_DEFAULT** | 1.301 ms | raw_secret_hits=0 |
