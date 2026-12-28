# ZeroStack Harness Integration Guide (Solo & Enterprise)

Copy-paste recipes for integrating **ZeroStack `v2.1.0`** (or just 1–2 standalone pillars) into major **commercial coding harnesses**, **open-source agent frameworks**, and **MCP clients**.

> **Turnkey Streaming Proxy & 1-Command Setup (`v2.1.0` GA):** `HyperGate` ships native **incremental chunked SSE** (`Transfer-Encoding: chunked`, `request_stream()`, `make_pinned_sse_stream_transport`) with fail-closed `EgressPolicy` IP pinning, OpenAI `[DONE]` / Anthropic `event:` typing, `/v1/messages?beta=true` (Claude Code), `/v1/responses` (Codex CLI), and split-chunk `StructuredStreamUnmasker` reassembly. Native provider auth covers **AWS Bedrock SigV4 + binary event-stream**, **Azure OpenAI**, and **Google Vertex AI OAuth2**. Start the gateway with `python3 -m zerostack.cli gateway serve --config-dir ./zerostack-config` (refuses non-loopback binds unless `--bind-container` + auth enabled; `--validate-only --json` for CI/preflight). Generate ready-to-use hook configs in one command via `zeroguard setup --harness <antigravity|claude|codex|hermes|cursor> --dir "$PWD"` (now available in **both** Python and compiled Rust `zeroguard-rs`).

---

## 1-Command Harness Setup (`zeroguard setup`)

Scaffold non-destructive hook/config templates (`dry-run` first, never overwrites existing files; Hermes wrapper scripts created `0o700`) for all 5 supported harnesses using **either** the Python CLI (`python3 -m zerostack.cli guard setup`, `python3 zeroguard-py/cli.py setup`, or `zeroguard setup` after `pip install`) **or** the compiled Rust binary (`zeroguard-rs`, full `setup` parity; `--target-dir` accepted as an alias for `--dir`):

```bash
# Preview changes without writing files
python3 -m zerostack.cli guard setup --harness hermes --dir "$PWD" --dry-run

# Write configs for any supported harness (or `zeroguard setup ...` in Python or Rust)
python3 -m zerostack.cli guard setup --harness <antigravity|claude|codex|hermes|cursor> --dir "$PWD"
```

Run the turnkey loopback gateway with live pinned SSE streaming:

```bash
# Preflight-check ${ENV_VAR} placeholders & configs (exit 0 when ready)
python3 -m zerostack.cli gateway serve --config-dir ./zerostack-config --validate-only --json

# Serve OpenAI + Anthropic compatible loopback proxy (with PII masking + pinned SSE)
python3 -m zerostack.cli gateway serve --config-dir ./zerostack-config --host 127.0.0.1 --port 8787
```

---

## Integration Matrix

| Harness / Framework | Policy Firewall (`ZeroGuard`) | PII Vault (`ZeroLeak`) | Read-Only Tools (`ZeroMCP`) | Budgets / Audit / OTel |
| :--- | :---: | :---: | :---: | :---: |
| **Hermes Agent** (Nous Research) | Native `--harness hermes` (`pre_tool_call`, `pre_llm_call`, `post_tool_call`) + Python plugin | `pre_llm_call` surrogate egress block + `base_url` proxy | `mcp_servers:` stdio | `zeroguard lint ~/.hermes/skills` + `AuditOutboxV2` |
| **Claude Code** | Native `--harness claude` (`.claude/settings.json`) | `ANTHROPIC_BASE_URL` / `wrap_anthropic` | `.mcp.json` / `claude mcp add` | `BudgetLedgerV2` + `OTLPHTTPExporterV2` |
| **OpenAI Codex CLI** | Native `--harness codex` | `OPENAI_BASE_URL` / `wrap_openai` | `mcp_servers` stdio | `BudgetLedgerV2` + `OTLPHTTPExporterV2` |
| **Google Antigravity** | Native `--harness antigravity` (`.agents/hooks.json`) | `PreToolUse` surrogate egress block | `mcpServers` stdio | `Stop` finish freshness + `lint --strict` |
| **Cursor / Windsurf / Cline / Claude Desktop / VS Code** | `ZeroGuardEngine` inside MCP server | `ThreeRepMasker` inside MCP / gateway | `.cursor/mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json` | `AgentTrace` spans |
| **LangChain / LangGraph** | `@vault.protect_tool` + `ZeroGuardEngine` | `RunnableLambda` pre/post masking | `ZeroMCP` tool adapter | `AuditOutboxV2` + `OTLPHTTPExporterV2` |
| **OpenAI SDK / OpenAI Agents SDK** | `ZeroGuardEngine` tool guardrail | `wrap_openai(client)` | `ZeroMCP` tools | `ZeroStackPipeline` |
| **Anthropic SDK / Agent SDK** | `ZeroGuardEngine` tool guardrail | `wrap_anthropic(client)` | `ZeroMCP` tools | `ZeroStackPipeline` |
| **Google ADK / CrewAI / AutoGen / PydanticAI** | `ZeroGuardEngine` pre-tool wrapper | `ZeroLeak.mask()` / `unmask()` | `ZeroMCP` tools | `ZeroLoop` + `AgentTrace` |

---

## 1. Hermes Agent (Nous Research)

`ZeroGuard` ships **first-class `--harness hermes` support** in both Python (`zeroguard-py`) and the 2.8 MB Rust binary (`zeroguard-rs`). Blocked shell commands (`terminal`/`bash`/`shell`), protected file writes (`write_file`/`edit_file`/`patch`), denied `mcp_*` tools, and surrogate PII leaks in `pre_llm_call` return **exit code `2`** with `{"decision": "deny", "reason": "..."}` so Hermes fails closed.

### A. Shell Hooks (`~/.hermes/config.yaml`)

```yaml
hooks:
  pre_tool_call:
    - script: /abs/path/to/zeroguard-hermes-pre-tool.sh
  pre_llm_call:
    - script: /abs/path/to/zeroguard-hermes-pre-llm.sh
  post_tool_call:
    - script: /abs/path/to/zeroguard-hermes-post-tool.sh
```

Example wrapper (`/abs/path/to/zeroguard-hermes-pre-tool.sh`, `chmod +x`):

```bash
#!/usr/bin/env bash
set -euo pipefail
exec /abs/path/to/zeroguard hook pre_tool_call --harness hermes --policy "$HOME/.zeroguard/policy.json"
```

Use the same one-liner with `pre_llm_call` and `post_tool_call`. (Or swap the binary for `python3 /abs/path/to/ZeroGuard/zeroguard-py/cli.py hook pre_tool_call --harness hermes`.)

### B. Python Plugin Hook (`ctx.register_hook`)

```python
import json
from zeroguard import handle_hook_event

def register(ctx):
    def _guard_tool(event):
        payload = json.dumps({
            "session_id": getattr(event, "session_id", "hermes"),
            "tool_name": getattr(event, "tool_name", ""),
            "arguments": getattr(event, "arguments", {}) or {},
        }).encode("utf-8")
        rc, out = handle_hook_event("hermes", "pre_tool_call", payload)
        if rc == 2:
            raise PermissionError(json.loads(out)["reason"])

    ctx.register_hook("pre_tool_call", _guard_tool)
```

### C. MCP Server Wiring (`~/.hermes/config.yaml`)

Remember Hermes auto-prefixes MCP tools as `mcp_<server_name>_<tool_name>`, so policy `deny_tools` rules should match `mcp_zeromcp_*` (or `mcp_external_*`):

```yaml
mcp_servers:
  zeromcp:
    command: python3
    args:
      - /abs/path/to/ZeroMCP/zeromcp-py/zeromcp.py
```

Verify and reload inside Hermes:

```bash
hermes mcp test zeromcp
/reload mcp
```

### D. Guarding Self-Evolving Hermes Skills

```bash
# Typecheck newly learned or promoted skills before promotion
zeroguard lint ~/.hermes/skills --strict

# Prevent edits from silently weakening policy rules
zeroguard check --policy-diff base_policy.json head_policy.json
```

---

## 2. Claude Code

Add deterministic `PreToolUse`, `PostToolUse`, and `Stop` hooks in `.claude/settings.json` (project) or `~/.claude/settings.json` (global):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "/abs/path/to/zeroguard hook PreToolUse --harness claude"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "/abs/path/to/zeroguard hook PostToolUse --harness claude"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/abs/path/to/zeroguard hook Stop --harness claude"
          }
        ]
      }
    ]
  }
}
```

Lint your `CLAUDE.md` rules with:

```bash
zeroguard lint CLAUDE.md --strict
```

Wire `ZeroMCP` as a Claude Code MCP server:

```bash
claude mcp add zeromcp -- python3 /abs/path/to/ZeroMCP/zeromcp-py/zeromcp.py
```

---

## 3. OpenAI Codex CLI

`ZeroGuard` supports the `--harness codex` hook protocol (`PreToolUse`, `PostToolUse`, `Stop`) using the same JSON contract (`tool_name`, `tool_input`, `session_id`):

```bash
# Dry-run Codex hook evaluation locally
echo '{"session_id":"codex-1","tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}' \
  | zeroguard hook PreToolUse --harness codex --policy .zeroguard/policy.json

# Typecheck AGENTS.md instructions
zeroguard lint AGENTS.md --strict
```

---

## 4. Google Antigravity

Place `.agents/hooks.json` in your workspace root (`PreToolUse` returns exit `0` + empty stdout on `ALLOW`/`WARN` to respect Antigravity's fail-closed contract):

```json
{
  "zeroguard": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [{ "type": "command", "command": "'/abs/path/to/zeroguard' hook PreToolUse --harness antigravity", "timeout": 5 }]
      },
      {
        "matcher": "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
        "hooks": [{ "type": "command", "command": "'/abs/path/to/zeroguard' hook PreToolUse --harness antigravity", "timeout": 5 }]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
        "hooks": [{ "type": "command", "command": "'/abs/path/to/zeroguard' hook PostToolUse --harness antigravity", "timeout": 5 }]
      }
    ],
    "PostInvocation": [
      {
        "hooks": [{ "type": "command", "command": "'/abs/path/to/zeroguard' hook PostInvocation --harness antigravity", "timeout": 5 }]
      }
    ],
    "Stop": [
      {
        "hooks": [{ "type": "command", "command": "'/abs/path/to/zeroguard' hook Stop --harness antigravity", "timeout": 5 }]
      }
    ]
  }
}
```

---

## 5. Cursor, Windsurf, Cline, Claude Desktop & VS Code (MCP)

Drop `ZeroMCP` into any MCP-capable editor or desktop client:

- **Cursor:** `.cursor/mcp.json`
- **Claude Desktop:** `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows)
- **VS Code / Cline:** `.vscode/mcp.json`

```json
{
  "mcpServers": {
    "zeromcp": {
      "command": "python3",
      "args": ["/abs/path/to/ZeroMCP/zeromcp-py/zeromcp.py"]
    }
  }
}
```

---

## 6. Open-Source Python Agent Frameworks

### A. OpenAI SDK & Anthropic SDK (1-Line Drop-In)

```python
from zerostack import EnterpriseConfig, ZeroStackPipeline, wrap_openai, wrap_anthropic

pipeline = ZeroStackPipeline(EnterpriseConfig(app_name="MyApp"))
# openai_client = wrap_openai(OpenAI(), pipeline=pipeline)
# anthropic_client = wrap_anthropic(Anthropic(), pipeline=pipeline)
```

### B. Universal Framework Wrapper (LangGraph, CrewAI, AutoGen, Google ADK, PydanticAI)

Use `ZeroLeak` + `ZeroGuard` directly around any model call and tool dispatch — works with **zero framework lock-in** and zero external dependencies:

```python
from ecosystem_loader import zeroleak, zeroguard

vault = zeroleak.ZeroLeak()
guard = zeroguard.ZeroGuardEngine([
    zeroguard.PolicyRule(
        rule_id="no-surrogate-egress",
        trigger=zeroguard.RuleTrigger.TOOL,
        deny_tools=["external_*"],
        block_surrogate_egress=True,
    ),
])

def guarded_turn(user_text: str, trace_id: str, invoke_model):
    with vault.trace_context(trace_id):
        masked = vault.mask(user_text, trace_id=trace_id)
        model_reply = invoke_model(masked)
        return vault.unmask(model_reply, trace_id=trace_id)

def guarded_tool_call(tool_name: str, args: dict, execute_fn, session_id: str):
    verdict = guard.evaluate_tool_call(tool_name, args, session_id=session_id)
    if not verdict.allowed:
        raise PermissionError(verdict.reason)
    return execute_fn(**args)
```

### C. LangChain / LangGraph `RunnableLambda` Pattern

```python
from langchain_core.runnables import RunnableLambda
from ecosystem_loader import zeroleak

vault = zeroleak.ZeroLeak()

def make_zeroleak_chain(model, trace_id: str):
    return (
        RunnableLambda(lambda text: vault.mask(text, trace_id=trace_id))
        | model
        | RunnableLambda(lambda resp: vault.unmask(str(getattr(resp, "content", resp)), trace_id=trace_id))
    )
```

> **Security Note:** Do **not** rely on LangChain `BaseCallbackHandler` (`on_llm_start`) to mask PII — callback mutations are observational and do not rewrite outbound wire payloads.

---

## See Also

- [`QUICKSTART.md`](../QUICKSTART.md) — 60-second `doctor` → `init` → `arb-report` initiation
- [`ENTERPRISE_PLAYBOOK.md`](../ENTERPRISE_PLAYBOOK.md) — 6-engine enterprise architecture & rollout patterns
- [`docs/v2/ARB_STARTER_KIT.md`](v2/ARB_STARTER_KIT.md) — pre-filled Architecture Review Board & InfoSec questionnaire
- [`SECURITY.md`](../SECURITY.md) — vulnerability reporting, patch targets, and SBOM provenance
