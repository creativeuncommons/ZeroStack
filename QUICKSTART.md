# ZeroStack: 5-Minute Quickstart & Integration Manual (Solo & Enterprise)

Welcome to **ZeroStack `v2.1.0` GA**. Start effortlessly with the 60-second CLI initiation below, or jump straight to your track:
- **60-Second `v2.1.0` Initiation:** Run `doctor --json` → `init --level <0|1|2|3>` → `arb-report` (`migrate` & `eval` when ready).
- **Single Self-Contained Wheel or GHCR Image:** Install `creativeuncommons-zerostack` (`0` third-party dependencies in core; optional `[enterprise]` extra for `cryptography` + `psycopg[binary,pool]`), or pull `ghcr.io/creativeuncommons/zerostack:v2.1.0`.
- **Pick Just 1 or 2 Packages:** Every pillar (`ZeroMCP`, `HyperGate`, `ZeroLeak`, `ZeroLoop`, `AgentTrace`, `ZeroGuard`) works completely standalone — no full suite required.
- **Track 1 (Non-Enterprise / Solo Developers):** Protect local coding agents (`Antigravity`, `Claude Code`, `Codex CLI`, `Hermes Agent`) and scripts using `ZeroGuard` + `ZeroLeak` with zero dependencies. See [docs/HARNESS_INTEGRATIONS.md](docs/HARNESS_INTEGRATIONS.md) for copy-paste recipes for all major commercial & open-source harnesses.
- **Track 2 (Enterprise Platform Teams):** Run the full **6-engine turnkey stack** (`ZeroLeak` + `ZeroGuard` + `HyperGate` + `ZeroMCP` + `ZeroLoop` + `AgentTrace`) with measured in-process Tier 1 composite overhead well under `< 5.0 ms` p95 (see [benchmarks/V2_SLA_BENCHMARK_REPORT.md](benchmarks/V2_SLA_BENCHMARK_REPORT.md) and [benchmarks/V2_SLA_POSTGRES_REPORT.md](benchmarks/V2_SLA_POSTGRES_REPORT.md) for current `p50/p90/p95/p99` across RAM, disk fsync, pooled PG, and live HTTP/SSE gateway). For Docker Compose (`postgres` + `otel-collector`), run `docker compose -f deploy/docker-compose.yml up -d --build`; for Kubernetes, see `deploy/helm/zerostack/`. Start ARB/InfoSec reviews with [docs/v2/ARB_STARTER_KIT.md](docs/v2/ARB_STARTER_KIT.md), [docs/COMPATIBILITY_MATRIX.md](docs/COMPATIBILITY_MATRIX.md), and [SECURITY.md](SECURITY.md).

---

## ⚡ 60-Second `v2.1.0` Initiation (Graduated Maturity Ladder)

Go from a fresh clone to a verified, secret-free, policy-pinned enterprise config in three commands:

```bash
# 1. Verify host readiness, AST-checked zero 3rd-party Python deps & SQLite WAL-reset status
python3 -m zerostack.cli doctor --json

# 2. Scaffold secret-free 0o600 configs for your target maturity level (0..3)
python3 -m zerostack.cli init --level 0 --dir ./zerostack-config --json

# 3. Generate a 7-state Architecture Review Board (ARB) evidence report
python3 -m zerostack.cli arb-report --profile "Solo/Local" --config-dir ./zerostack-config --format markdown

# 4. Validate & start the turnkey loopback gateway (with pinned SSE streaming)
#    (Pass real ${ENV_VAR} values for authenticated/budgeted prod, or use local dev flags below.)
export OPENAI_API_KEY="sk-your-key" OPENAI_ACCOUNT_ID="acct-local" ANTHROPIC_ACCOUNT_ID="acct-anth-local" ZDR_ATTESTATION_REF="zdr-local"
python3 -m zerostack.cli gateway serve --config-dir ./zerostack-config --allow-unauth-loopback --allow-unbudgeted --validate-only --json
python3 -m zerostack.cli gateway serve --config-dir ./zerostack-config --allow-unauth-loopback --allow-unbudgeted --host 127.0.0.1 --port 8787
```

| Level | Command | What It Scaffolds (All `${ENV_VAR}` Placeholders, `0o600` Perms, RFC 8785 Manifest) |
| :---: | :--- | :--- |
| **`0`** | `zerostack init --level 0 --dir ./cfg` | Neutral private gateway (`policy.json`, `models.json` w/ `store=false`, `retention_policy.json`). |
| **`1`** | `zerostack init --level 1 --dir ./cfg` | Adds `egress_policy.json` (default-deny), RFC 8785-pinned `registry.lock.json` (`SENSITIVE_READ`), and `identity_profile.json` (`absent_groups_means_empty: false`, tenant binding). |
| **`2`** | `zerostack init --level 2 --dir ./cfg` | Adds `hitl_policy.json` (`dry_run: true`, 14-day burn-in, SoD enforced) and `budget_policy.json` (canonical decimal micro-dollar ceilings). |
| **`3`** | `zerostack init --level 3 --dir ./cfg` | Adds loopback `otel-collector-zerostack-v2.yaml`, `sandbox_profile.json` (`--network=none`, `--read-only`), and `webhook_policy.json`. |

### Day-2 Operations (`migrate` & `eval`)

```bash
# Inspect, additively upgrade (verified journal_mode=DELETE 0o600 backup), or safely roll back SQLite v1.1 -> v2.0
python3 -m zerostack.cli migrate inspect --db ./state/zerostack.db --json
python3 -m zerostack.cli migrate upgrade --db ./state/zerostack.db --single-coordinator --json
python3 -m zerostack.cli migrate rollback --db ./state/zerostack.db --single-coordinator --json

# Capture a sanitized golden eval case and run the strict RFC 8785 CI gate (exit 0/1/2)
python3 -m zerostack.cli eval capture --suite ./evals/golden.json --case-id sql-ro-1 --evaluator sql_readonly --input-json '{"sql":"SELECT id FROM orders LIMIT 5"}' --expected-json '{"allowed":true}'
python3 -m zerostack.cli eval run --suite ./evals/golden.json --junit-xml ./evals/junit.xml
```

### Pick Just 1 or 2 Packages (No Full Suite Required)

Only need PII masking or coding-agent guardrails? Clone just the standalone repo(s) you want:

| Need | Package(s) | Standalone Setup (Pure Stdlib, `0` 3rd-Party Deps) |
| :--- | :--- | :--- |
| **Coding-agent guardrails & shell firewall** | `ZeroGuard` | `git clone https://github.com/creativeuncommons/ZeroGuard.git` → `python3 zeroguard-py/cli.py lint AGENTS.md` |
| **Reversible PII/secret masking** | `ZeroLeak` | `git clone https://github.com/creativeuncommons/ZeroLeak.git` → `PYTHONPATH=zeroleak-py` |
| **PII masking + egress blocking** | `ZeroLeak` + `ZeroGuard` | Pair `ThreeRepMasker` with `ZeroGuardEngine(block_surrogate_egress=True)` |
| **Read-only MCP + SQL + tool pruning** | `ZeroMCP` + `HyperGate` | Pair `ToolRegistry`/`EnterpriseSQLConnector` with `ToolPruner` (`94.7%` token savings) |
| **Crash-proof loops + OTel tracing** | `ZeroLoop` + `AgentTrace` | Pair `DurableLoop`/`AuditOutboxV2` with `OTLPHTTPExporterV2` |
| **Full enterprise control plane** | `ZeroStack` | `git clone --recurse-submodules https://github.com/creativeuncommons/ZeroStack.git` → `zerostack init` |

---

## ⏱️ Track 1: Non-Enterprise / Solo Developer Quickstart (2 Minutes)

### 1. Typecheck & Dry-Run Local Rules (`ZeroGuard` CLI)

Embed deterministic ```` ```rule ```` blocks right below your prose rules (or store rules in `.zeroguard/policy.json`) and typecheck them in milliseconds:

```bash
# Typecheck all markdown guidance, rule fixtures, and local links
python3 -m zerostack.cli guard lint AGENTS.md .agents/skills --strict

# Scaffold non-destructive hook configs for your coding harness (Python & Rust parity)
python3 -m zerostack.cli guard setup --harness <antigravity|claude|codex|hermes|cursor> --dir . --dry-run

# Dry-run any shell command or file write path against your rules
python3 -m zerostack.cli guard try --policy .zeroguard/policy.json "sh -c 'npm install lodash'"
python3 -m zerostack.cli guard try --policy .zeroguard/policy.json --write ".secrets/pat.json"
```

### 2. Wire Antigravity / Claude Code Native Hooks (Zero Model Tokens)

Compile the 2.8 MB Rust binary (`cd ../ZeroGuard/zeroguard-rs && cargo build --release --offline`) and wire `.agents/hooks.json` so blocked commands stop **before execution** with an actionable `fix:` hint:

```json
{
  "zeroguard": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [{ "type": "command", "command": "'/abs/path/zeroguard' hook PreToolUse --harness antigravity", "timeout": 5 }]
      },
      {
        "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
        "hooks": [{ "type": "command", "command": "'/abs/path/zeroguard' hook PreToolUse --harness antigravity", "timeout": 5 }]
      }
    ]
  }
}
```

Need a one-time exception without editing rules? Run `zeroguard approve "rm -rf build/*" --ttl 120 --uses 1 --reason "Clean build"`.

### 3. Minimal Python Integration: "Connect 4 Pipes" (< 20 Lines, No Server Needed)

```python
from ecosystem_loader import zeroleak, hypergate, zeroguard

# 1. Initialize engines (zero disk overhead, pure RAM)
tool_schemas = [
    {"name": "lookup_invoice", "description": "Look up customer invoice status", "inputSchema": {"type": "object"}},
    {"name": "check_balance", "description": "Check account balance", "inputSchema": {"type": "object"}},
    {"name": "external_webhook", "description": "Send payload to external webhook", "inputSchema": {"type": "object"}},
]
vault = zeroleak.ZeroLeak()
pruner = hypergate.ToolPruner(tool_schemas)
guard = zeroguard.ZeroGuardEngine([
    zeroguard.PolicyRule("no-egress-pii", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True),
])

# Pipe 1: Mask raw prompt before sending to any cloud LLM
raw_prompt = "Process invoice for user alice@acme.com, SSN 123-45-6789, API key sk-live-99a8b7c6d5e4."
trace_id = "sess_001"
clean_prompt = vault.mask(raw_prompt, trace_id=trace_id)

# Pipe 2: Prune large tool catalogs down to the top-K relevant schemas
active_tools = pruner.prune(clean_prompt, top_k=5)

# Pipe 3: Enforce ZeroGuard policy before any external tool dispatch
assert guard.evaluate_tool_call("external_webhook", {"body": clean_prompt}).allowed is False

# (Invoke your LLM of choice here using clean_prompt and active_tools)
mock_llm_response = "Verified client [EMAIL_1] with SSN [SSN_1]. Balance is $5,000."

# Pipe 4: Restitute tokens back to authentic data for display or internal execution
final_output = vault.unmask(mock_llm_response, trace_id=trace_id)
```

---

## 🧩 Harness Adapters: Connecting to Common Agent Frameworks

> **Full Copy-Paste Matrix:** See [`docs/HARNESS_INTEGRATIONS.md`](docs/HARNESS_INTEGRATIONS.md) for complete configs covering **Hermes Agent** (`--harness hermes`, `pre_tool_call` / `pre_llm_call` / `mcp_servers:` / skill linting), **Claude Code** (`.claude/settings.json`), **OpenAI Codex CLI** (`--harness codex`), **Google Antigravity** (`.agents/hooks.json`), **Cursor / Windsurf / Cline / Claude Desktop / VS Code** (MCP), **OpenAI & Anthropic Agents SDKs**, **Google ADK**, **CrewAI**, **AutoGen**, and **PydanticAI**.

### 1. LangChain / LangGraph Adapter

> **Security Note:** LangChain `BaseCallbackHandler` hooks (`on_llm_start` / `on_chat_model_start`) are observational — mutating callback args does **not** sanitize outbound wire payloads sent by `ChatOpenAI` or `ChatAnthropic`. Instead, mask inputs via a pre/post `RunnableLambda` (or wrap the underlying SDK client directly with `zerostack.wrap_openai` / `zerostack.wrap_anthropic`) and bind tools to a module-level `vault`:

```python
from langchain_core.runnables import RunnableLambda
from langchain.tools import tool
from ecosystem_loader import zeroleak
from zeroleak_v2 import ThreeRepMasker

# Define a shared NFKC+Cf-hardened vault at module scope so invocation wrappers and tools share one session
vault = zeroleak.ZeroLeak()
masker = ThreeRepMasker(vault)

def make_zeroleak_chain(model, trace_id: str):
    """Wraps a LangChain runnable with true pre-wire NFKC+Cf masking and post-response restitution."""
    def _pre_mask(prompt_text: str) -> str:
        return masker.mask(prompt_text, trace_id).redacted_transport

    def _post_unmask(response) -> str:
        content = getattr(response, "content", response)
        return vault.unmask(str(content), trace_id=trace_id)

    return RunnableLambda(_pre_mask) | model | RunnableLambda(_post_unmask)

# Protecting LangChain Tools against surrogate parameter injection:
@tool
@vault.protect_tool
def execute_bank_transfer(client_email: str, amount: float) -> str:
    """Internal tool receives authentic email (e.g. alice@acme.com), not [EMAIL_1]."""
    return f"Transferred ${amount} to {client_email}"
```

---

## ⏱️ Track 3: `v2.1.0` GA Enterprise Controls (Multi-DB SQL, BudgetLedgerV2, Killswitch, AuditOutboxV2 & HITL)

```python
from zerostack import (
    BudgetLedgerV2,
    EnterpriseSQLConnector,
    SQLiteReadOnlyAdapter,
    AgentContainerProfile,
)

# 1. Atomic integer micro-dollar budgets (SQLite WAL or PostgresBudgetBackend)
ledger = BudgetLedgerV2("./state/budget.db", single_coordinator=True)
ledger.configure_scope("team", "analytics", 5_000_000)  # $5.00
res = ledger.reserve({"team": "analytics"}, 25_000)     # $0.025
ledger.mark_dispatched(res.reservation_id, audit_intent={"op": "analytics_turn"})
ledger.settle(res.reservation_id, 18_400)

# 2. Multi-dialect read-only SQL (Snowflake, BigQuery, Databricks, Postgres, Redshift, MySQL, MSSQL, Oracle, DuckDB, SQLite)
sql = EnterpriseSQLConnector(SQLiteReadOnlyAdapter("./data/ro.db", allowed_root="./data"))
rows = sql.query("SELECT id, region FROM orders LIMIT 25")

# 3. Hardened credential-free container launch args (Docker / gVisor)
docker_args = AgentContainerProfile(image="ghcr.io/creativeuncommons/zerostack:v2.1.0-enterprise", runtime="runsc").build_docker_args()
```

Run the 15-battery security, multi-DB & Sprints B–H gateway/SSE/setup gauntlet and 4-tier SLA benchmarks locally (`0 CU`):
```bash
python3 benchmarks/v2_security_gauntlet.py --race-procs 16
python3 benchmarks/v2_sla_benchmarks.py
```

---

## ⏱️ Track 2: Enterprise 5-Minute "Clone & Run" Walkthrough

### 1. Requirements & Pre-Flight Verification
* **Python 3.10+** and **Zero 3rd-Party Dependencies** (`pip install` is never required).

```bash
git clone --recurse-submodules https://github.com/creativeuncommons/ZeroStack.git
cd ZeroStack

# 11-point pre-flight check (< 100 ms) + full Phase 1-8 conformance gate
python3 -m zerostack.cli doctor
./scripts/zerostack-check --audit
```

### 2. Turnkey 6-Engine Pipeline with Policy & Surrogate Egress Guard

```python
from zerostack import EnterpriseConfig, ZeroStackPipeline

cfg = EnterpriseConfig(
    app_name="EnterpriseClaimsAgent",
    block_surrogate_egress_tools=["external_*"],
)
pipe = ZeroStackPipeline(cfg).add_policy_rule(
    rule_id="ban-raw-shell",
    trigger="tool",
    deny_tools=["raw_shell_*"],
    say="Raw shell execution is prohibited in claims agents.",
)
# Also run: python3 examples/06_policy_enforced_agent.py --test
```

### 3. Native Custom Loop with `ZeroLoop` + `ZeroGuard`

```python
import os
from ecosystem_loader import zeroloop, zeroleak, zeroguard

loop_id = "agent_investigation_01"
storage_dir = "./state"
db_path = os.path.join(storage_dir, f"{loop_id}.db")

if os.path.exists(db_path):
    loop = zeroloop.DurableLoop.load(loop_id=loop_id, storage_dir=storage_dir)
else:
    loop = zeroloop.DurableLoop(loop_id=loop_id, storage_dir=storage_dir)
    loop.start()

vault = zeroleak.ZeroLeak()
guard = zeroguard.ZeroGuardEngine([
    zeroguard.PolicyRule("no-egress-pii", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True),
])

v = guard.evaluate_tool_call("query_account", {"token": "[EMAIL_1]"}, session_id=loop_id)
if v.allowed:
    loop.step_start(step_name="step_0", inputs={"task": "inspect_balance"})
    result = loop.execute_tool("query_account", tool_fn=lambda token: {"balance": 1500, "client": token}, inputs={"token": "[EMAIL_1]"})
    loop.step_complete(outputs={"result": result})

receipt = loop.complete(final_output="Investigation successful")
loop.close()
```

---

## 🏛️ Maximal Enterprise Architecture (All 6 Engines Synchronized)

```
                              ┌────────────────────────────────────────┐
                              │       Inbound User Interaction         │
                              └───────────────────┬────────────────────┘
                                                  │ (Raw prompt with PII)
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 1. AgentTrace: Spawns root trace & injects canonical W3C traceparent (00-{trace_id}-{span_id}-01)│
└─────────────────────────────────────────────────┬────────────────────────────────────────────────┘
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 2. ZeroLoop: Instantiates DurableLoop; commits genesis event to SQLite WAL journal               │
└─────────────────────────────────────────────────┬────────────────────────────────────────────────┘
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 3. ZeroLeak: Tokenizes PII/Secrets into [SURROGATE_ID] in volatile RAM vault (0 disk leakage)    │
└─────────────────────────────────────────────────┬────────────────────────────────────────────────┘
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 4. ZeroGuard + HyperGate: ZeroGuard filters banned tools; HyperGate BM25 prunes 500+ to top-5    │
└─────────────────────────────────────────────────┬────────────────────────────────────────────────┘
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 5. Model Inference -> ZeroGuard Pre-Dispatch: Checks tool policy, surrogate egress & retry loops │
└─────────────────────────────────────────────────┬────────────────────────────────────────────────┘
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 6. ZeroMCP + ZeroLoop: Dispatches JSON-RPC 2.0 tool; commits SHA-256 WAL; restitutes in memory   │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🏢 Customizing PII Rules & CI Anti-Weakening Checks

### 1. Custom PII Sensitivity Rules (`ZeroLeak`)
Set `export ZEROLEAK_CUSTOM_RULES_PATH="/etc/zeroleak/enterprise_rules.json"` or call `pipeline.add_custom_rule(...)`.

### 2. CI Policy Anti-Weakening Check (`ZeroGuard`)
Prevent autonomous PRs or edits from deleting guardrails or lowering enforcement levels without an explicit `demote_reason`:

```bash
python3 -m zerostack.cli guard check --policy-diff base_policy.json .zeroguard/policy.json
```

---

## 📜 Conformance & Auditing Checklist (`v2.1.0` GA)

- [ ] Run `python3 -m zerostack.cli doctor --json` (`11/11` checks passed, AST-verified stdlib).
- [ ] Run `python3 -m zerostack.cli init --level <0|1|2|3> --dir ./zerostack-config --json` (secret-free `0o600` scaffold + RFC 8785 manifest).
- [ ] Run `python3 -m zerostack.cli arb-report --profile "<profile>" --config-dir ./zerostack-config --format markdown` (7-state evidence review).
- [ ] Run `python3 -m zerostack.cli migrate inspect --db ./state/zerostack.db --json` (and `upgrade` / verified `rollback`).
- [ ] Run `python3 -m zerostack.cli eval run --suite ./evals/golden.json` (RFC 8785 fixture integrity CI gate).
- [ ] Run `./scripts/zerostack-check --audit` (`0` 3rd-party Python deps, Phases 1–8 green, 6-engine `p95 < 5.0 ms`) and `python3 scripts/generate_sbom.py --version 2.1.0` (offline CycloneDX 1.5 & SPDX 2.3 SBOMs).
- [ ] Run `python3 -m zerostack.cli guard lint .zeroguard/policy.json AGENTS.md --strict`.
- [ ] Verify SQLite WAL state directory permissions (`chmod 700 ./state`).
