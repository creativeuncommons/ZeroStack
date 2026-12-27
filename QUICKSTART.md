# ZeroStack: 5-Minute Quickstart & Integration Manual (Solo & Enterprise)

Welcome to **ZeroStack**. Choose your track below:
- **Track 1 (Non-Enterprise / Solo Developers):** Protect local coding agents (`Antigravity`, `Claude Code`, `Codex CLI`) and scripts using `ZeroGuard` + `ZeroLeak` with zero dependencies.
- **Track 2 (Enterprise Platform Teams):** Run the full **6-engine turnkey stack** (`ZeroLeak` + `ZeroGuard` + `HyperGate` + `ZeroMCP` + `ZeroLoop` + `AgentTrace`) in < 1.5 ms p95 per turn.

---

## ⏱️ Track 1: Non-Enterprise / Solo Developer Quickstart (2 Minutes)

### 1. Typecheck & Dry-Run Local Rules (`ZeroGuard` CLI)

Embed deterministic ```` ```rule ```` blocks right below your prose rules (or store rules in `.zeroguard/policy.json`) and typecheck them in milliseconds:

```bash
# Typecheck all markdown guidance, rule fixtures, and local links
python3 -m zerostack.cli guard lint AGENTS.md .agents/skills --strict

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

### 1. LangChain / LangGraph Adapter

> **Security Note:** LangChain `BaseCallbackHandler` hooks (`on_llm_start` / `on_chat_model_start`) are observational — mutating callback args does **not** sanitize outbound wire payloads sent by `ChatOpenAI` or `ChatAnthropic`. Instead, mask inputs via a pre/post `RunnableLambda` (or wrap the underlying SDK client directly with `zerostack.wrap_openai` / `zerostack.wrap_anthropic`) and bind tools to a module-level `vault`:

```python
from langchain_core.runnables import RunnableLambda
from langchain.tools import tool
from ecosystem_loader import zeroleak

# Define a shared in-memory vault at module scope so invocation wrappers and tools share one session
vault = zeroleak.ZeroLeak()

def make_zeroleak_chain(model, trace_id: str):
    """Wraps a LangChain runnable with true pre-wire masking and post-response restitution."""
    def _pre_mask(prompt_text: str) -> str:
        return vault.mask(prompt_text, trace_id=trace_id)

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

## ⏱️ Track 3: v2.0 Gate G3 Enterprise Controls (Multi-DB SQL, BudgetLedgerV2, Killswitch & HITL)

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
ledger.mark_dispatched(res.reservation_id)
ledger.settle(res.reservation_id, 18_400)

# 2. Multi-dialect read-only SQL (Snowflake, BigQuery, Databricks, Postgres, Redshift, MySQL, MSSQL, Oracle, DuckDB, SQLite)
sql = EnterpriseSQLConnector(SQLiteReadOnlyAdapter("./data/ro.db", allowed_root="./data"))
rows = sql.query("SELECT id, region FROM orders LIMIT 25")

# 3. Hardened credential-free container launch args (Docker / gVisor)
docker_args = AgentContainerProfile(image="zerostack/worker:2.0", runtime="runsc").build_docker_args()
```

Run the enhanced 7-battery security & multi-DB vulnerability gauntlet locally (0 CU):
```bash
python3 benchmarks/v2_security_gauntlet.py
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

## 📜 Conformance & Auditing Checklist

- [ ] Run `python3 -m zerostack.cli doctor` (`11/11 CHECKS PASSED`).
- [ ] Run `./scripts/zerostack-check --audit` (`0` 3rd-party deps, Phases 1–8 green, 6-engine `p95 < 5.0 ms`).
- [ ] Run `python3 -m zerostack.cli guard lint .zeroguard/policy.json AGENTS.md --strict`.
- [ ] Verify SQLite WAL state directory permissions (`chmod 700 ./state`).
