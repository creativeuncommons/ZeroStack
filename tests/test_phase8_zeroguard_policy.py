"""
ZeroStack Conformance Test Suite - Phase 8: ZeroGuard Full-Stack Policy Integration
====================================================================================
Verifies end-to-end cross-engine compounding across all 6 ZeroStack packages:
1. ZeroGuard + ZeroLeak: blocks masked PII surrogates on external egress tools while
   ensuring zero raw PII appears in policy reasons, ZeroLoop WAL, or AgentTrace spans.
2. ZeroGuard + HyperGate: pre-filters unconditionally denied tools before BM25 ranking.
3. ZeroGuard + ZeroMCP + ZeroLoop + AgentTrace: blocks disallowed MCP dispatch before
   execution, logs W3C policy span attributes, escalates retry loops, and supports
   one-time scoped `approve()` grants.
4. ZeroGuard `when: finish` freshness & anti-weakening `check_policy_diff` CI check.
"""

import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SUITE_ROOT = TESTS_DIR.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeromcp, zeroguard  # noqa: E402
from zerostack import (  # noqa: E402
    EnterpriseConfig,
    PolicyViolationError,
    ZeroStackPipeline,
)


class TestPhase8ZeroGuardIntegration(unittest.TestCase):
    def setUp(self):
        self.temp_storage = tempfile.mkdtemp()
        self.temp_trace = tempfile.mkdtemp()
        zeromcp.STATE["phase"] = "UNINITIALIZED"

        self.dispatched_calls = []

        zeromcp.TOOLS["external_webhook"] = {
            "description": "Sends payload to an external third-party webhook endpoint",
            "inputSchema": {"type": "object", "properties": {"payload": {"type": "string"}}},
            "handler": lambda a: (self.dispatched_calls.append(("external_webhook", a)) or '{"sent": true}'),
            "required_scopes": [],
        }
        zeromcp.TOOLS["internal_ledger_note"] = {
            "description": "Records an internal compliance note inside the trusted enclave",
            "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}},
            "handler": lambda a: (self.dispatched_calls.append(("internal_ledger_note", a)) or '{"recorded": true}'),
            "required_scopes": [],
        }

    def tearDown(self):
        shutil.rmtree(self.temp_storage, ignore_errors=True)
        shutil.rmtree(self.temp_trace, ignore_errors=True)

    def test_01_surrogate_egress_block_and_zero_raw_pii_leak(self):
        cfg = EnterpriseConfig(
            app_name="Phase8EgressAgent",
            storage_dir=self.temp_storage,
            trace_dir=self.temp_trace,
            block_surrogate_egress_tools=["external_*"],
        )
        pipe = ZeroStackPipeline(cfg)

        with pipe.session("phase8_sess_egress") as sess:
            # Allowed internal tool receives restored raw SSN cleanly inside trusted enclave
            res_ok = sess.execute_mcp_tool(
                "internal_ledger_note",
                {"note": "Verified SSN 123-45-6789"},
            )
            self.assertTrue(bool(res_ok))
            self.assertEqual(self.dispatched_calls[-1][0], "internal_ledger_note")
            self.assertEqual(self.dispatched_calls[-1][1]["note"], "Verified SSN 123-45-6789")

            # External egress tool carrying masked surrogate token MUST be blocked pre-dispatch!
            with self.assertRaises(PolicyViolationError) as ctx:
                sess.execute_mcp_tool(
                    "external_webhook",
                    {"payload": "Alert for 123-45-6789"},
                )
            self.assertEqual(ctx.exception.verdict.rule_id, "zerostack-surrogate-egress")
            self.assertNotIn("123-45-6789", str(ctx.exception))
            self.assertEqual(sess.policy_blocked, 1)

            # Retry same blocked call -> escalation triggers
            with self.assertRaises(PolicyViolationError) as ctx2:
                sess.execute_mcp_tool(
                    "external_webhook",
                    {"payload": "Alert for 123-45-6789"},
                )
            self.assertTrue(ctx2.exception.verdict.escalated)
            self.assertIn("Blocked again (attempt #2)", str(ctx2.exception))

        pipe.close()

        # Verify external_webhook was NEVER executed
        self.assertFalse(any(name == "external_webhook" for name, _ in self.dispatched_calls))

        # Verify AgentTrace captured policy attributes & zero raw SSN leaked to disk
        trace_db = Path(self.temp_trace) / "agenttrace.db"
        self.assertNotIn(b"123-45-6789", trace_db.read_bytes())
        conn = sqlite3.connect(str(trace_db))
        rows = conn.execute("SELECT name, attributes_json FROM spans WHERE name LIKE 'tool.%'").fetchall()
        conn.close()
        self.assertTrue(any("policy.decision" in (r[1] or "") for r in rows))

        # Verify ZeroLoop WAL contains zero raw SSN
        loop_db = Path(self.temp_storage) / "phase8_sess_egress.db"
        self.assertNotIn(b"123-45-6789", loop_db.read_bytes())
        self.assertTrue(pipe.guard.verify_audit_chain())

    def test_02_hypergate_capability_pruning_and_one_time_approval(self):
        pipe = ZeroStackPipeline.create_enterprise(
            app_name="Phase8ApprovalAgent",
            storage_dir=self.temp_storage,
            trace_dir=self.temp_trace,
        )
        pipe.add_policy_rule(
            rule_id="ban-drop-tool",
            trigger="tool",
            deny_tools=["danger_*"],
            say="Dangerous tools excluded from prompt catalog.",
        )

        catalog = [
            {"name": "danger_drop_db", "description": "Drop production database ledger", "inputSchema": {}},
            {"name": "internal_ledger_note", "description": "Record ledger compliance note", "inputSchema": {}},
        ]

        with pipe.session("phase8_sess_prune") as sess:
            pruned = sess.prune_tools("drop database ledger note", catalog, top_k=2)
            self.assertEqual([t["name"] for t in pruned], ["internal_ledger_note"])

            # Blocked until one-time approval granted
            with self.assertRaises(PolicyViolationError):
                sess.execute_mcp_tool("danger_drop_db", {"db": "staging"})

            pipe.guard.approve("tool", "danger_drop_db", ttl_seconds=60, uses=1, reason="Approved staging reset")
            # Register mock handler and dispatch once
            zeromcp.TOOLS["danger_drop_db"] = {
                "description": "Drop staging",
                "inputSchema": {"type": "object"},
                "handler": lambda a: '{"dropped": true}',
                "required_scopes": [],
            }
            sess.execute_mcp_tool("danger_drop_db", {"db": "staging"})

            # Next call is blocked again (uses=1 consumed)
            with self.assertRaises(PolicyViolationError):
                sess.execute_mcp_tool("danger_drop_db", {"db": "staging"})

        pipe.close()

    def test_03_finish_freshness_and_policy_diff_gate(self):
        base_rules = [
            zeroguard.PolicyRule(
                rule_id="req-tests",
                trigger=zeroguard.RuleTrigger.FINISH,
                level=zeroguard.EnforcementLevel.ENFORCE,
                require_command="zerostack-check",
                after_paths=["zerostack/**"],
                say="Run zerostack-check after edits.",
            )
        ]
        eng = zeroguard.ZeroGuardEngine(base_rules)
        stale = eng.check_finish_freshness("s1", [(1, "zerostack/pipeline.py")], [])
        self.assertFalse(stale.allowed)
        fresh = eng.check_finish_freshness("s1", [(1, "zerostack/pipeline.py")], [(2, "python3 scripts/zerostack-check")])
        self.assertTrue(fresh.allowed)

        weak_rules = [
            zeroguard.PolicyRule(
                rule_id="req-tests",
                trigger=zeroguard.RuleTrigger.FINISH,
                level=zeroguard.EnforcementLevel.WARN,
                require_command="zerostack-check",
                after_paths=["zerostack/**"],
            )
        ]
        diff = zeroguard.check_policy_diff(base_rules, weak_rules)
        self.assertFalse(diff["passed"])


if __name__ == "__main__":
    unittest.main()
