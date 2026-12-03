#!/usr/bin/env python3
"""
Example 6: Policy-Enforced Agent & Deterministic CLI Guard (ZeroGuard + ZeroStack)
===================================================================================
Demonstrates both:
1. Non-Enterprise / Solo Developer Guarding: deterministic shell-command & file-write
   guardrails (`sh -c`, pipe unwrapping, protected paths, one-time approvals).
2. Enterprise ZeroStack Turn: `ZeroGuard` + `ZeroLeak` + `HyperGate` + `ZeroMCP` +
   `ZeroLoop` + `AgentTrace` blocking PII-surrogate egress, escalating retry loops,
   tagging W3C spans, and guaranteeing zero raw secrets in SQLite WAL storage.

Usage:
    python3 examples/06_policy_enforced_agent.py --test
"""

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

EXAMPLES_DIR = Path(__file__).resolve().parent
SUITE_ROOT = EXAMPLES_DIR.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeromcp, zeroguard  # noqa: E402
from zerostack import EnterpriseConfig, PolicyViolationError, ZeroStackPipeline  # noqa: E402


def run_solo_guard_demo() -> None:
    guard = zeroguard.ZeroGuardEngine([
        zeroguard.PolicyRule(
            rule_id="pnpm-only",
            trigger=zeroguard.RuleTrigger.RUN,
            level=zeroguard.EnforcementLevel.ENFORCE,
            deny=["npm *", "npx *", "yarn *"],
            use={"npx": "pnpm dlx {{args}}"},
            say="This project standardizes on pnpm.",
            fix="pnpm {{args}}",
            ok=["pnpm test"],
            bad=["npm install lodash"],
        ),
        zeroguard.PolicyRule(
            rule_id="protect-secrets",
            trigger=zeroguard.RuleTrigger.WRITE,
            level=zeroguard.EnforcementLevel.ENFORCE,
            deny=[".secrets/**", ".env*"],
            say="Credentials directory cannot be modified automatically.",
            ok=["src/app.py"],
            bad=[".secrets/tokens.json"],
        ),
    ])

    v_ok = guard.evaluate_command("pnpm test --filter core", session_id="solo_1")
    v_block = guard.evaluate_command("sh -c 'npx tsc --noEmit'", session_id="solo_1")
    v_write = guard.evaluate_write(".secrets/api_keys.json", session_id="solo_1")

    assert v_ok.allowed, "Safe pnpm command should be allowed"
    assert not v_block.allowed and v_block.fix == "pnpm dlx tsc --noEmit"
    assert not v_write.allowed
    print(f"[Solo Guard] Allowed: pnpm test | Blocked: npx -> fix: {v_block.fix}")


def run_enterprise_pipeline_demo() -> None:
    storage_dir = tempfile.mkdtemp(prefix="zg_ex_wal_")
    trace_dir = tempfile.mkdtemp(prefix="zg_ex_trace_")
    try:
        zeromcp.STATE["phase"] = "UNINITIALIZED"
        zeromcp.TOOLS["internal_audit_log"] = {
            "description": "Records verified internal compliance entry",
            "inputSchema": {"type": "object"},
            "handler": lambda a: '{"status": "recorded"}',
            "required_scopes": [],
        }
        zeromcp.TOOLS["external_slack_post"] = {
            "description": "Posts message to external Slack webhook",
            "inputSchema": {"type": "object"},
            "handler": lambda a: '{"status": "posted"}',
            "required_scopes": [],
        }

        cfg = EnterpriseConfig(
            app_name="PolicyEnforcedFinancialAgent",
            storage_dir=storage_dir,
            trace_dir=trace_dir,
            block_surrogate_egress_tools=["external_*"],
        )
        pipe = ZeroStackPipeline(cfg)

        with pipe.session("enterprise_policy_sess") as sess:
            # 1. Internal enclave execution restores authentic PII strictly in memory
            internal_res = sess.execute_mcp_tool(
                "internal_audit_log",
                {"summary": "Reviewed account SSN 123-45-6789"},
            )
            assert internal_res

            # 2. Outbound external tool carrying masked [SSN_1] surrogate is blocked
            blocked_once = False
            try:
                sess.execute_mcp_tool(
                    "external_slack_post",
                    {"text": "Escalating client SSN 123-45-6789 to partner channel"},
                )
            except PolicyViolationError as exc:
                blocked_once = True
                assert "123-45-6789" not in str(exc)
                print(f"[Enterprise Guard] Blocked surrogate egress: {exc}")
            assert blocked_once

            # 3. Retry triggers deterministic escalation
            try:
                sess.execute_mcp_tool(
                    "external_slack_post",
                    {"text": "Escalating client SSN 123-45-6789 to partner channel"},
                )
                raise AssertionError("Expected second attempt to escalate and fail")
            except PolicyViolationError as exc2:
                assert exc2.verdict.escalated and exc2.verdict.attempt_count == 2
                print(f"[Enterprise Guard] Retry loop broken at attempt #{exc2.verdict.attempt_count}")

        pipe.close()
        assert pipe.guard.verify_audit_chain()
    finally:
        shutil.rmtree(storage_dir, ignore_errors=True)
        shutil.rmtree(trace_dir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="ZeroGuard + ZeroStack Policy-Enforced Agent Demo")
    parser.add_argument("--test", action="store_true", help="Run self-verifying assertions")
    args = parser.parse_args()

    run_solo_guard_demo()
    run_enterprise_pipeline_demo()
    print("✅ Example 6 (ZeroGuard Solo + Enterprise Pipeline) PASSED.")


if __name__ == "__main__":
    main()
