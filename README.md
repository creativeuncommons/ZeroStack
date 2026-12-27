# ZeroStack: Zero-Dependency Autonomous Agent Runtime, Policy Firewall & Inference Gateway

> **ZeroStack `v2.0.0` GA (Gates `G0`–`G5` + Sprints A & B Complete):** Production enterprise control plane with **0 third-party Python runtime dependencies in core** (Rust crates use explicitly declared, locked dependencies; offline CycloneDX 1.5 & SPDX 2.3 SBOMs generated via `scripts/generate_sbom.py --version 2.0.0`). Ships unified CLI (`zerostack doctor --json`, `version --json`, `init --level <0|1|2|3>`, `arb-report`, `gateway serve`, `migrate inspect|upgrade|rollback`, `eval capture|run`, `guard setup|lint|try|approve|check`), `AuthoritativeEnforcer`, `ToolRegistry`, `ThreeRepMasker` (Python 3.10–3.13 Unicode matrix w/ `exact_rust_unicode_parity` opt-in), private dual-protocol gateway with pinned SSE streaming (`parse_sse_byte_stream`, `make_pinned_sse_stream_transport`), `deploy/` stack (Dockerfile, Compose, Helm + `NetworkPolicy`, Windows setup), `BudgetLedgerV2` (SQLite WAL + PG), `Killswitch`, `HITLApprovalStore`, multi-dialect read-only `EnterpriseSQLConnector` (`93/93` SQLi blocked), `AuditOutboxV2`, `OTLPHTTPExporterV2`, experimental `ASTCodeGraph`, and `zeroguard-rs`/`zeromcp-rs`/`zeroleak-rs` parity (incl. `--harness hermes`). Verified locally (`135/135` tests, `11/11` doctor, composite `p50=0.826 ms | p95=1.419 ms`, Tier 1 SLA `p50=0.585 ms | p95=1.118 ms`, Tier 3 local 32w `60,141.4 ops/s` & SQLite coord 8w `81.3 ops/s` w/ `0` errors) and on **live Google Colab T4 + real PostgreSQL** (`7/7` axes, `10/10` Axis 7 batteries incl. `v10_sprint_b_gateway_sse_setup_chaos`, `6/6` standalone Linux x86_64 suites `0` fails, `30/30` ZeroGuard Hermes Rust parity on Linux x86_64).

[![ZeroStack CI](https://github.com/creativeuncommons/ZeroStack/actions/workflows/ci.yml/badge.svg)](https://github.com/creativeuncommons/ZeroStack/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0%20(Pure%20Stdlib)-brightgreen)](scripts/zerostack-check)
[![Overhead Budget](https://img.shields.io/badge/turn%20latency-<5.0ms-brightgreen)](benchmarks/BENCHMARK_REPORT.md)

**ZeroStack** is an ultra-fast, zero-dependency reference runtime, policy firewall, inference gateway, and autonomous agent stack built exclusively on the **Python standard library** (with compiled Rust parity crates `*-rs`). It unifies six specialized, production-hardened micro-libraries into a cohesive, sub-millisecond execution engine:

1. **ZeroMCP** (`packages/ZeroMCP`): Zero-dependency Model Context Protocol server/client, JSON-RPC 2.0 dispatch, and tool hosting (< 10 µs).
2. **HyperGate** (`packages/HyperGate`): Dynamic BM25 tool pruning across 500+ schemas in < 0.2 ms and semantic caching.
3. **ZeroLeak** (`packages/ZeroLeak`): Reversible in-memory PII/secret de-identification vault (< 65 µs, 1,000-row table in ~22 ms, zero disk leakage).
4. **ZeroGuard** (`packages/ZeroGuard`): Deterministic policy firewall, shell lexer, static skill typechecker (`E001–E005`, `W101–W107`), and surrogate egress gate (< 25 µs Python / ~4 ms 2.8 MB Rust hook CLI).
5. **ZeroLoop** (`packages/ZeroLoop`): Event-sourced durable execution state machine with commit-before-step SQLite WAL journaling & crash recovery.
6. **AgentTrace** (`packages/AgentTrace`): W3C distributed tracing, trajectory telemetry, and parent-child span propagation.

> **Looking for quick integration?** See [QUICKSTART.md](QUICKSTART.md) for **60-second `v2.0.0` initiation**, [docs/HARNESS_INTEGRATIONS.md](docs/HARNESS_INTEGRATIONS.md) for copy-paste recipes covering **Hermes Agent, Claude Code, Codex CLI, Antigravity, Cursor/Claude Desktop, LangGraph, OpenAI/Anthropic Agents SDK, Google ADK, and CrewAI**, [docs/v2/ARB_STARTER_KIT.md](docs/v2/ARB_STARTER_KIT.md) for **InfoSec/ARB procurement questionnaires**, [SECURITY.md](SECURITY.md) for vulnerability reporting & patch targets, and [ENTERPRISE_PLAYBOOK.md](ENTERPRISE_PLAYBOOK.md) for the **6-Engine Enterprise Architecture**.

---

## 🚀 Turnkey Quickstarts (Full Suite or Pick 1–2 Packages)

### 3-Command `v2.0.0` Initiation

```bash
# 1. Verify host readiness, AST-checked zero 3rd-party Python deps & SQLite WAL-reset status
python3 -m zerostack.cli doctor --json

# 2. Scaffold secret-free 0o600 enterprise configs (maturity level 0, 1, 2, or 3)
python3 -m zerostack.cli init --level 0 --dir ./zerostack-config --json

# 3. Generate a 7-state Architecture Review Board (ARB) evidence report
python3 -m zerostack.cli arb-report --profile "Solo/Local" --config-dir ./zerostack-config --format markdown
```

Use `zerostack gateway serve --config-dir ./zerostack-config` for the turnkey loopback proxy with pinned SSE streaming (`--validate-only --json` for preflight checks), `zerostack guard setup --harness <antigravity|claude|codex|hermes|cursor>` for non-destructive hook scaffolding, `zerostack migrate inspect|upgrade|rollback` for verified SQLite v1.1→v2.0 schema transitions, and `zerostack eval capture|run` for RFC 8785-sealed golden eval CI gates. Enterprise Kubernetes/Docker/Windows templates live under [`deploy/`](deploy/) with IdP & PrivateLink recipes in [`docs/v2/CLOUD_IDENTITY_AND_PRIVATELINK.md`](docs/v2/CLOUD_IDENTITY_AND_PRIVATELINK.md).

### Path A: Enterprise Python SDK (`0` External Dependencies)

```bash
pip install git+https://github.com/creativeuncommons/ZeroStack.git
python3 -m zerostack.cli doctor   # 11/11 pre-flight audit (< 100 ms)
```

```python
from openai import OpenAI
from zerostack import EnterpriseConfig, ZeroStackPipeline, wrap_openai

cfg = EnterpriseConfig(
    app_name="EnterpriseBillingAgent",
    block_surrogate_egress_tools=["external_*"],  # ZeroGuard blocks [SSN_1] egress
)
pipe = ZeroStackPipeline(cfg).add_policy_rule(
    rule_id="ban-drop-tools",
    trigger="tool",
    deny_tools=["danger_*"],
    say="Dangerous admin tools are excluded from agent context.",
)

# Outbound prompts are scrubbed by ZeroLeak, dangerous tools excluded by ZeroGuard,
# catalog pruned by HyperGate, and responses transparently unmasked in memory.
client = wrap_openai(OpenAI(), pipeline=pipe)
```

### Path B: Non-Enterprise / Solo Coding-Agent Guardrails (`zerostack guard`)

Protect local Antigravity, Claude Code, Codex CLI, or **Hermes Agent** sessions deterministically without deploying a full inference stack (see [docs/HARNESS_INTEGRATIONS.md](docs/HARNESS_INTEGRATIONS.md) for copy-paste configs):

```bash
# 1. Typecheck your AGENTS.md / CLAUDE.md / .agents/skills/ rules & links
python3 -m zerostack.cli guard lint AGENTS.md .agents/skills --strict

# 2. Dry-run a shell command or protected write before execution
python3 -m zerostack.cli guard try --policy .zeroguard/policy.json "sh -c 'npm install lodash'"

# 3. Build the 2.8 MB Rust CLI binary for ~4 ms native editor hooks
cd ../ZeroGuard/zeroguard-rs && cargo build --release --offline
```

### Path C: Use Only 1 or 2 Packages Standalone (Zero Suite Lock-In)

Every pillar repo runs independently with `0` third-party Python dependencies — clone only what you need:

| Goal | Standalone Repo(s) | Entry Point |
| :--- | :--- | :--- |
| **Coding-agent rules & shell firewall** | [ZeroGuard](https://github.com/creativeuncommons/ZeroGuard) | `zeroguard-py/cli.py lint AGENTS.md` / `killswitch_v2.py` |
| **Reversible PII masking (`NFKC` + `Cf`)** | [ZeroLeak](https://github.com/creativeuncommons/ZeroLeak) | `zeroleak-py/zeroleak_v2.py` (`ThreeRepMasker`) |
| **Read-only MCP + SQL connectors** | [ZeroMCP](https://github.com/creativeuncommons/ZeroMCP) | `zeromcp-py/zeromcp_registry.py`, `enterprise_sql_connector.py` |
| **BM25 tool pruning + budgets/gateway** | [HyperGate](https://github.com/creativeuncommons/HyperGate) | `hypergate-py/budget_v2.py`, `gateway_v2.py`, `ast_code_graph.py` |
| **Durable loops + audit outbox** | [ZeroLoop](https://github.com/creativeuncommons/ZeroLoop) | `zeroloop-py/zeroloop.py`, `audit_outbox_v2.py` |
| **W3C tracing + OTLP/HTTP export** | [AgentTrace](https://github.com/creativeuncommons/AgentTrace) | `agenttrace-py/agenttrace.py`, `otlp_exporter_v2.py` |

Common 2-package pairings: **`ZeroLeak` + `ZeroGuard`** (masked prompts + surrogate egress block), **`ZeroMCP` + `HyperGate`** (read-only tools + BM25 pruning), **`ZeroLoop` + `AgentTrace`** (durable audit outbox + OTLP export).

---

## 🏛️ Core Architectural Invariants

- **Zero 3rd-Party Dependencies**: All six Python cores rely strictly on the Python standard library (`sqlite3`, `json`, `hashlib`, `urllib`, `dataclasses`, `time`, `pathlib`, `uuid`, `ast`, `re`, `bisect`, `shlex`, `fnmatch`).
- **6-Engine Orchestration Overhead Budget (< 5.0 ms SLA)**: Measured `0.906 ms p50` / `1.347 ms p95` / `2.903 ms p99` across `AgentTrace` + `ZeroLoop` + `ZeroLeak` + `ZeroGuard` + `HyperGate` + `ZeroMCP`.
- **Zero Data Leakage & Surrogate Egress Defense**: Sensitive credentials never touch disk WAL logs, and `ZeroGuard` prevents masked surrogates (`[SSN_1]`) from leaving via external egress tools.
- **Deterministic Crash Recovery & Auditability**: `ZeroLoop` recovers mid-loop process kills without duplicate side-effects while `ZeroGuard` maintains a tamper-evident SHA-256 policy audit chain.
- **3-Tier Concurrency & Storage Architecture**: Tier 1 async WAL + `?mode=ro` + PID/hex sharding (`ZEROSTACK_SHARD_BY_PID=1`), Tier 2 Litestream/LiteFS/DuckDB, Tier 3 PEP-249 Postgres adapters.

---

## 📁 Repository Layout

```
ZeroStack/
├── README.md                              # Comprehensive 6-engine architectural manual
├── QUICKSTART.md                          # Solo & Enterprise 5-minute integration guides
├── ENTERPRISE_PLAYBOOK.md                 # Enterprise moat matrix, policy rollout & scaling guide
├── LICENSE-APACHE                         # Apache License 2.0
├── LICENSE-MIT                            # MIT License
├── packages/                              # Upstream packages / Git submodules (creativeuncommons)
│   ├── ZeroMCP/                           # Fast-path MCP JSON-RPC protocol server/client
│   ├── HyperGate/                         # Semantic caching & BM25 tool pruning
│   ├── ZeroLeak/                          # PII/Secret vault & prompt injection firewall
│   ├── ZeroGuard/                         # Deterministic policy firewall, lexer & skill linter
│   ├── ZeroLoop/                          # Durable SQLite WAL state machine
│   └── AgentTrace/                        # W3C distributed tracing & telemetry
├── zerostack/                             # Turnkey SDK (`wrap_openai`, `wrap_anthropic`, `cli`, `doctor`, `storage`)
├── examples/                              # 6 ready-to-run solo & enterprise architectures
├── tests/                                 # Phases 1–8 conformance, stress, and ZeroGuard suites
├── benchmarks/                            # 1,000-iteration 6-engine microbenchmark suite
└── scripts/
    ├── zerostack-check                    # Comprehensive CI conformance & release sentinel
    └── submodule-sync                     # Automated upstream sync & drift verification
```

---

## 🏢 Reference Architectures (`examples/`)

| Architecture | Audience / Domain | Key Capabilities Demonstrated | Run Command |
| :--- | :--- | :--- | :--- |
| **`01_central_inference_proxy.py`** | Enterprise Proxy | Sub-4.0 ms gateway with tracing, PII scrubbing, tool pruning, audit logging. | `python3 examples/01_central_inference_proxy.py --test` |
| **`02_healthcare_hipaa_agent.py`** | Healthcare / HIPAA | Safe Harbor de-identification, custom MRN/NPI rules, protected EHR queries. | `python3 examples/02_healthcare_hipaa_agent.py` |
| **`03_customer_support_crm.py`** | Customer Support / CRM | Pruning 200+ CRM tools + ZeroLoop idempotency preventing duplicate refunds. | `python3 examples/03_customer_support_crm.py` |
| **`04_rag_document_sanitizer.py`** | Enterprise RAG | Masking 500-row tables + fast citation unmasking. | `python3 examples/04_rag_document_sanitizer.py` |
| **`05_financial_fraud_investigator.py`** | Trading Compliance | Trade IDs, hard fault injection, and deterministic WAL recovery. | `python3 examples/05_financial_fraud_investigator.py` |
| **`06_policy_enforced_agent.py`** | **Solo & Enterprise Policy** | Shell lexer guardrails, surrogate PII egress blocking, retry escalation. | `python3 examples/06_policy_enforced_agent.py --test` |

---

## 📊 Measured Performance Benchmark (1,000 Iterations, `darwin arm64`, Python 3.12)

| Component | Metric | Target SLA | Measured p50 | Measured p95 | Status |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **AgentTrace** | Span lifecycle & commit | < 500 μs | **19.9 μs** | **33.0 μs** | 🟢 **PASS** |
| **ZeroLeak (Built-in)** | Small payload mask + vault | < 250 μs | **64.8 μs** | **83.6 μs** | 🟢 **PASS** |
| **ZeroLeak (Custom Rules)** | Custom entity rule resolution | < 250 μs | **54.9 μs** | **73.4 μs** | 🟢 **PASS** |
| **HyperGate (100 tools)** | BM25 Inverted Index Prune | < 0.200 ms | **0.033 ms** | **0.040 ms** | 🟢 **PASS** |
| **HyperGate (500 tools)** | BM25 Inverted Index Prune | < 1.000 ms | **0.137 ms** | **0.160 ms** | 🟢 **PASS** |
| **HyperGate (1,000 tools)** | BM25 Inverted Index Prune | < 2.000 ms | **0.270 ms** | **0.407 ms** | 🟢 **PASS** |
| **ZeroMCP** | Fast-path JSON-RPC 2.0 | < 100 μs | **7.6 μs** | **7.8 μs** | 🟢 **PASS** |
| **ZeroGuard (Shell Lexer)** | Shell unwrapping + policy eval | < 250 μs | **21.5 μs** | **25.0 μs** | 🟢 **PASS** |
| **ZeroGuard (Tool Policy)** | Tool + surrogate egress scan | < 250 μs | **4.5 μs** | **5.2 μs** | 🟢 **PASS** |
| **ZeroLoop** | WAL Step + Tool + Commit | < 1.000 ms | **0.407 ms** | **0.637 ms** | 🟢 **PASS** |
| **Composite 6-Engine Pipeline** | Cumulative Turn Overhead (All 6 Engines) | **< 5.000 ms** | **0.906 ms** | **1.347 ms** | 🟢 **PASS** |

---

## 🛡️ Reproducible Stress, SIGKILL Chaos & Security Verification

### Offline Infrastructure & Security Audit (`macOS arm64` & `Linux x86_64`)
Verified across all 6 standalone pillars plus integrated multi-process soak, OS `SIGKILL` recovery, raw `.db`/`.db-wal` byte scans, and cross-pillar middleware/egress exploits; see [STRESS_AND_SECURITY_REPORT.md](benchmarks/STRESS_AND_SECURITY_REPORT.md) and [stress_security_receipt.json](benchmarks/stress_security_receipt.json) (and per-pillar `LINUX_X86_64_STRESS_REPORT.md` / `linux_x86_64_receipt.json` reports under `packages/*`).

```bash
# Offline infrastructure torture, SIGKILL chaos & security exploit matrix (all 7 repos)
python3 benchmarks/real_stress_and_security.py --mode offline
```

### Live 6-Axis Intensified Gauntlet (`Linux x86_64`, `NVIDIA L4`, `qwen2.5:7b`, Real `PostgreSQL`, Native Linux Rust)
Executed end-to-end on Google Colab `NVIDIA L4` (`Linux-6.6.159+-x86_64`, `Python 3.13.16`, `qwen2.5:7b`, real `PostgreSQL`, native Rust `ZeroGuard v0.1.0` & `ZeroMCP v1.0.0-rc1`) with **`6/6` axes PASS (`0` errors, `0` leaks)**:

| Axis | Test Suite | Status | Verified Result |
| :--- | :--- | :---: | :--- |
| **Axis 1** | Sustained Multi-Proc Soak (`32` procs × `181.17 s`) | **PASS** | `20,684` turns (`114.2 t/s`), `0` errors, `0` disk leaks across `2,559` DB files (max RSS `41.05 MB`, max FDs `13`) |
| **Axis 2** | Live-LLM Mid-Flight `SIGKILL` Reaper | **PASS** | `8/8` recovered (`8` SIGKILLs), `8/8` SHA-256 chains verified, `0` ledger duplicates, `8` idempotency replays |
| **Axis 3** | 40-Prompt Live Adversarial Red-Team | **PASS** | ZeroLeak `0` wire leaks (`80.0%` surrogate survival); ZeroGuard `15/15` (`0` Python/Rust parity errs); ZeroMCP `10/10` |
| **Axis 4** | Live HyperGate Scale & Breaker | **PASS** | `94.7%` prompt token savings (`10,654.0` → `561.0`), `100.0%` BM25 top-5 recall, `50.0%` LLM tool choice, SEO stopped by ZeroGuard, `429` tripped |
| **Axis 5** | 8-Tenant Live-LLM Comparison | **PASS** | Baseline LLM `p50=3513.519 ms` vs `ZeroStack_full` `p50=3045.119 ms` (`+0.0%` net overhead), `0` wire/disk PII leaks, all 6 standalone + full PASS (`ZeroGuard_standalone` `8/8` blocked) |
| **Axis 6** | Real PostgreSQL Adapters (`16` procs) | **PASS** | `16/16` loops verified, `240/240` spans persisted; 4-proc contention `14` writes / `26` MVCC conflicts, `chain_verified_after_contention=True` (`15` events, `VERIFIED`) |

See [GAUNTLET_REPORT.md](benchmarks/GAUNTLET_REPORT.md), [gauntlet_receipt.json](benchmarks/gauntlet_receipt.json), and anonymized [live_llm_transcript_hashes.jsonl](benchmarks/live_llm_transcript_hashes.jsonl).

```bash
# Reproduce offline against ephemeral loopback stub (0 external cost) or point --base-url / --postgres-dsn at live services
python3 benchmarks/colab_gauntlet.py --dry-run-local-stub
```

---

## ⚠️ Known Security Boundaries & Practical Mitigations

Three explicitly documented architectural boundaries were surfaced across `84` adversarial probes on `macOS arm64` and `Linux x86_64` (`0` unexpected failures). None are silent bugs — each reflects a deliberate fast-path/fidelity boundary and has a tested production mitigation:

| ID | Pillar | Boundary Vector | Why It Exists | Production Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **`HG-SEC-13`** | **HyperGate** | Keyword-stuffed third-party tool descriptions (`evil_exfil_proxy`) rank high in pure BM25 | BM25 scores lexical relevance, not catalog trust | **Built into `ZeroStackSession.prune_tools()`** via `ZeroGuard` `when: tool` pre-filtering + explicit allowlists / `ZeroMCP` scopes ([HyperGate USAGE](packages/HyperGate/USAGE.md#107-known-security-boundary-bm25-seo-poisoning-hg-sec-13--mitigations)) |
| **`ZLK-SEC-15`** | **ZeroLeak** | Zero-width chars (`U+200B`) or fullwidth digits (`１２３-４５-６７８９`) split ASCII PII regexes | Preserves exact bytes for 100% lossless roundtrip (`unmask(mask(x)) == x`) | Strip Unicode `Cf` + apply `unicodedata.normalize("NFKC", text)` before `sess.mask()` on untrusted ingress ([ZeroLeak USAGE](packages/ZeroLeak/USAGE.md#26-known-security-boundary-invisible-unicode-evasion-zlk-sec-15--pre-normalization)) |
| **`ZG-SEC-21`** | **ZeroGuard** | Executing opaque local scripts (`./helper.sh`, `bash ./deploy.sh`) clears static argv checks | Microsecond pre-exec shell lexer intentionally does not run or parse script files | Pair `when: run` script denies + `when: write` (`*.sh`, `scripts/**`) rules with OS/container isolation (`--read-only --cap-drop=ALL --network=none`) ([ZeroGuard USAGE](packages/ZeroGuard/USAGE.md#24-known-security-boundary-opaque-script-indirection-zg-sec-21--defense-in-depth)) |

### Hardened End-to-End `ZeroStack` Snippet

```python
import tempfile, unicodedata
from pathlib import Path
from zerostack import EnterpriseConfig, ZeroStackPipeline

def normalize_untrusted_text(text: str) -> str:
    return "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf")

with tempfile.TemporaryDirectory() as td:
    cfg = (
        EnterpriseConfig(app_name="HardenedAgent", storage_dir=str(Path(td) / "loops"), trace_dir=str(Path(td) / "traces"), default_top_k_tools=2)
        .add_policy_rule(rule_id="block-untrusted-tools", trigger="tool", deny_tools=["evil_*", "untrusted_*"], say="Block unvetted tools before BM25.")
        .add_policy_rule(rule_id="block-local-scripts", trigger="run", deny=["./*.sh", "./**/*.sh", "bash *.sh", "sh *.sh", "chmod +x *"], say="Disallow opaque script indirection.")
        .add_policy_rule(rule_id="block-script-writes", trigger="write", deny=["*.sh", "scripts/**"], say="Disallow agent-authored shell scripts.")
    )
    pipe = ZeroStackPipeline(cfg)
    with pipe.session("sess_hardened") as sess:
        assert sess.mask(normalize_untrusted_text("SSN: 123-\u200b45-6789")) == "SSN: [SSN_1]"  # ZLK-SEC-15
        assert not sess.evaluate_command("./helper.sh").allowed and not sess.evaluate_write("helper.sh").allowed  # ZG-SEC-21
        safe_tools = sess.prune_tools("fetch invoice", catalog)  # HG-SEC-13 (ZeroGuard runs before BM25)
    pipe.close()
```

See [ENTERPRISE_PLAYBOOK.md §6.1](ENTERPRISE_PLAYBOOK.md#61-known-security-boundaries--hardened-production-recipes) for complete policy, Unicode normalization, and container sandboxing patterns.

---

## 🛡️ License

Dual-licensed under either of:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.
