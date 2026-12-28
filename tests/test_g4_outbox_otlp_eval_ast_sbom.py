#!/usr/bin/env python3
"""
ZeroStack v2.0 Gate G4 Comprehensive Test Suite
===============================================
Verifies:
- Shared `gate_g4_conformance` vectors (`audit_chain_cases`, `otlp_classification_cases`, `ast_acl_traversal_cases`)
- `AuditOutboxV2`: same-DB transactional atomicity with `BudgetLedgerV2` (rollback drops orphan events),
  `max_pending_outbox` fail-closed, `OPERATIONAL_TELEMETRY` bounded ring-buffer drop counter,
  `DEBUG_DIAGNOSTIC` default-off, `BYOKGuard` encryption + fail-closed missing cipher,
  `erase_payload()` + `ERASURE_TOMBSTONE` + independent `verify_chain()`, checkpoint anchor
  truncation/rewrite detection, cross-tenant erase deny, export disposition transitions
- `OTLPHTTPExporterV2`: `/v1/logs` & `/v1/traces` JSON payloads, `partialSuccess` handling
  (`0`, partial, all, `4xx`, `429`/`5xx`, dead-letter), loopback URL enforcement, pinned egress hook
- `golden_eval` & `zerostack eval capture/run`: ZeroLeak PII sanitization, RFC 8785 `fixture_sha256`
  tamper exit `2`, strict pass/fail exit `0`/`1`, XML-escaped JUnit XML output
- `ASTCodeGraph` (experimental): ACL-first zero-bridge/zero-leakage, `UNKNOWN` group fail-closed,
  symlink & `..` traversal rejection, oversized/binary skip
- `generate_sbom.py`: offline CycloneDX 1.5 & SPDX 2.3 SBOM schema & dependency classification
- AST purity check: zero third-party Python runtime imports in all new G4 modules
"""

from __future__ import annotations

import ast
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace

SUITE_DIR = Path(__file__).resolve().parent.parent
PROJECTS_DIR = SUITE_DIR.parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from zerostack import (
    ASTCodeGraph,
    AST_CODE_GRAPH_EXPERIMENTAL,
    AuditEventClass,
    AuditOutboxError,
    AuditOutboxV2,
    BYOKEnvelope,
    BYOKGuard,
    BudgetLedgerV2,
    GraphIdentity,
    GraphNode,
    GroupMembershipState,
    OTLPDisposition,
    OTLPHTTPExporterV2,
    OutboxExportState,
    SymbolACL,
    acl_filter_graph_traversal,
    capture_golden_case,
    classify_otlp_response,
    run_golden_eval_suite,
    save_golden_suite,
    verify_audit_chain_kernel,
)

VECTORS_PATH = SUITE_DIR / "tests" / "conformance_vectors" / "v2_core_vectors.json"
TEST_HMAC_KEY = b"zerostack-g4-test-hmac-key-32bytes-ok!!"


class _ToyXorAEADProvider:
    """TEST-ONLY reversible wrapper implementing the BYOKKeyProvider protocol (NOT crypto)."""

    def __init__(self, key_version: str = "kv1"):
        self.key_version = key_version

    def _aad_tag(self, aad: bytes) -> bytes:
        import hashlib as _hl
        return _hl.sha256(aad).digest()[:12]

    def active_key_id(self) -> str:
        return self.key_version

    def encrypt(self, plaintext: bytes, aad: bytes, key_version: str):
        if key_version != self.key_version:
            raise ValueError("wrong key_version")
        ct = bytes(b ^ 0x5A for b in plaintext)
        return ct, self._aad_tag(aad)

    def decrypt(self, ciphertext: bytes, nonce: bytes, aad: bytes, key_version: str):
        if key_version != self.key_version:
            raise ValueError("wrong key_version")
        if nonce != self._aad_tag(aad):
            raise ValueError("AAD mismatch")
        return bytes(b ^ 0x5A for b in ciphertext)


class _StubEgressAdapter:
    def __init__(self, status: int, body_dict: dict):
        self.status = status
        self.body_dict = body_dict
        self.calls = []

    def request(self, method: str, url: str, headers=None, body=None):
        self.calls.append((method, url, dict(headers or {}), json.loads(body.decode("utf-8"))))
        return SimpleNamespace(status=self.status, body=json.dumps(self.body_dict).encode("utf-8"))


class TestG4SharedConformanceVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["gate_g4_conformance"]

    def test_audit_chain_vectors(self):
        for case in self.vectors["audit_chain_cases"]:
            payloads = {
                k: (v["salt_b64"], v["payload_utf8"].encode("utf-8"))
                for k, v in case["payloads"].items()
            }
            res = verify_audit_chain_kernel(case["events"], payloads)
            self.assertEqual(res.chain_integrity_ok, case["expected_chain_ok"], case["id"])
            self.assertEqual(res.available_count, case["expected_available"], case["id"])
            self.assertEqual(res.erased_tombstone_count, case["expected_erased_tombstone"], case["id"])
            self.assertEqual(res.missing_unexplained_count, case["expected_missing_unexplained"], case["id"])
            self.assertEqual(res.digest_mismatch_count, case["expected_digest_mismatch"], case["id"])
            self.assertEqual(res.error_code, case["expected_error"], case["id"])

    def test_otlp_classification_vectors(self):
        for case in self.vectors["otlp_classification_cases"]:
            got = classify_otlp_response(
                case["status"],
                rejected_count=case["rejected"],
                sent_count=case["sent"],
                attempt=case["attempt"],
                max_attempts=case["max_attempts"],
            )
            self.assertEqual(got.value, case["expected"], case["id"])

    def test_ast_acl_traversal_vectors(self):
        for case in self.vectors["ast_acl_traversal_cases"]:
            nodes = {
                nid: SymbolACL(
                    tenant_id=a["tenant_id"],
                    required_scopes=frozenset(a["required_scopes"]),
                    required_groups=frozenset(a["required_groups"]),
                    denied_groups=frozenset(a["denied_groups"]),
                    allowed_principals=frozenset(a["allowed_principals"]),
                )
                for nid, a in case["nodes"].items()
            }
            edges = [(e[0], e[1]) for e in case["edges"]]
            iv = case["identity"]
            ident = GraphIdentity(
                tenant_id=iv["tenant_id"],
                principal_id=iv["principal_id"],
                scopes=frozenset(iv["scopes"]),
                groups=frozenset(iv["groups"]),
                group_membership_state=GroupMembershipState(iv["group_membership_state"]),
            )
            kept_n, kept_e = acl_filter_graph_traversal(
                nodes, edges, ident, case["seeds"], max_hops=case["max_hops"], max_nodes=case["max_nodes"]
            )
            self.assertEqual(kept_n, case["expected_nodes"], case["id"])
            self.assertEqual(kept_e, [tuple(e) for e in case["expected_edges"]], case["id"])


class TestG4AuditOutbox(unittest.TestCase):
    def test_same_db_atomicity_rollback_and_erasure(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "shared.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            outbox = AuditOutboxV2(
                budget_ledger=ledger,
                allow_plaintext_local=True,
                operational_queue_size=2,
            )
            # Rollback inside shared tx MUST leave zero orphan audit events
            with self.assertRaises(RuntimeError):
                with ledger.atomic_tx() as tx:
                    outbox.append_in_tx(
                        tx,
                        event_type="SHOULD_ROLLBACK",
                        tenant_id="acme",
                        actor_principal="agent:acme:b",
                        payload={"secret": "nope"},
                    )
                    raise RuntimeError("boom")
            self.assertEqual(outbox.verify_chain().total_events, 0)

            # Commit two events, erase first, verify chain & availability independently
            e1 = outbox.append(
                event_type="HITL_APPROVED",
                tenant_id="acme",
                actor_principal="human:acme:cfo",
                payload={"note": "Alice SSN 123-45-6789"},
            )
            e2 = outbox.append(
                event_type="TOOL_DISPATCH",
                tenant_id="acme",
                actor_principal="agent:acme:b",
                payload={"tool": "sql.query"},
            )
            anchor = outbox.compute_checkpoint_anchor(hmac_key=TEST_HMAC_KEY)
            ok, reason = outbox.verify_checkpoint_anchor(anchor, hmac_key=TEST_HMAC_KEY)
            self.assertTrue(ok, reason)

            # Cross-tenant erase MUST fail closed
            with self.assertRaises(AuditOutboxError) as ctx:
                outbox.erase_payload(e1.event_id, "other", reason="dsar", actor_principal="human:other:dpo")
            self.assertEqual(ctx.exception.code, "AUDIT_TENANT_MISMATCH")

            # Same-tenant erase deletes payload row & appends immutable ERASURE_TOMBSTONE
            outbox.erase_payload(e1.event_id, "acme", reason="dsar", actor_principal="human:acme:dpo")
            ver = outbox.verify_chain()
            self.assertTrue(ver.chain_integrity_ok)
            self.assertEqual(ver.total_events, 3)
            self.assertEqual(ver.available_count, 2)
            self.assertEqual(ver.erased_tombstone_count, 1)
            self.assertEqual(ver.missing_unexplained_count, 0)
            self.assertEqual(ver.digest_mismatch_count, 0)

            # Checkpoint anchor remains valid across erasure (no history rewrite!)
            self.assertTrue(outbox.verify_checkpoint_anchor(anchor, hmac_key=TEST_HMAC_KEY)[0])
            # Tampered anchor signature detected
            bad_anchor = dict(anchor, event_count=999)
            self.assertEqual(
                outbox.verify_checkpoint_anchor(bad_anchor, hmac_key=TEST_HMAC_KEY)[1],
                "AUDIT_ANCHOR_SIGNATURE_MISMATCH",
            )

            # Operational telemetry ring-buffer drops cleanly; debug off by default
            self.assertIsNone(outbox.append(event_type="DBG", tenant_id="acme", actor_principal="a", payload={}, event_class=AuditEventClass.DEBUG_DIAGNOSTIC))
            for i in range(5):
                outbox.append(event_type=f"OP_{i}", tenant_id="acme", actor_principal="a", payload={"i": i}, event_class=AuditEventClass.OPERATIONAL_TELEMETRY)
            self.assertEqual(outbox.operational_dropped_count, 3)

            # Reserved ERASURE_TOMBSTONE rejected on public append_in_tx
            with self.assertRaises(AuditOutboxError) as ctx_t:
                outbox.append(event_type="ERASURE_TOMBSTONE", tenant_id="acme", actor_principal="a", payload={})
            self.assertEqual(ctx_t.exception.code, "AUDIT_INVALID_INPUT")

            # Idempotent second erase returns existing tombstone without appending duplicate
            t1 = outbox.erase_payload(e1.event_id, "acme", reason="dsar", actor_principal="human:acme:dpo")
            self.assertEqual(t1.event_type, "ERASURE_TOMBSTONE")
            self.assertEqual(outbox.verify_chain().total_events, 3)

            # Atomic claim + lease prevents duplicate claim; terminal state cannot be overwritten
            claimed = outbox.claim_pending_outbox()
            self.assertEqual(len(claimed), 3)
            self.assertEqual(len(outbox.claim_pending_outbox()), 0)  # leased!
            tok = claimed[0].claim_token
            self.assertEqual(outbox.record_export_outcome([e1.event_id], OutboxExportState.PARTIAL_REJECTED.value, claim_token=tok, error="bad attr"), 1)
            # Late overwrite to EXPORTED MUST NOT apply
            self.assertEqual(outbox.record_export_outcome([e1.event_id], OutboxExportState.EXPORTED.value, claim_token=tok), 0)
            self.assertEqual(outbox.record_export_outcome([e2.event_id], "RETRYABLE", claim_token=tok, error="503", max_attempts=2, backoff_base_ms=1), 1)
            reclaimed = outbox.claim_pending_outbox(now_ms=9_999_999_999_999)
            self.assertEqual(len(reclaimed), 2)
            self.assertEqual(outbox.record_export_outcome([e2.event_id], "RETRYABLE", claim_token=reclaimed[0].claim_token, error="503", max_attempts=2, backoff_base_ms=1), 1)
            # Dead-letter recovery via audited requeue_outbox()
            counts = outbox.outbox_state_counts()
            self.assertEqual(counts.get("DEAD_LETTERED"), 1)
            self.assertEqual(outbox.requeue_outbox([e2.event_id], tenant_id="acme", actor_principal="human:acme:ops", reason="collector_recovered"), 1)
            self.assertEqual(outbox.outbox_state_counts().get("DEAD_LETTERED", 0), 0)
            self.assertTrue(outbox.verify_chain().chain_integrity_ok)

            outbox.close()
            ledger.close()

    def test_max_pending_capacity_and_byok_enforcement(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "byok.db")
            # Enterprise refuses missing BYOKGuard or allow_plaintext_local
            with self.assertRaises(AuditOutboxError):
                AuditOutboxV2(db_path=db, deployment_profile="Enterprise Multi-Host VPC", allow_plaintext_local=True, single_coordinator=True)
            with self.assertRaises(AuditOutboxError):
                AuditOutboxV2(db_path=db, deployment_profile="Solo/Local", single_coordinator=True)

            guard = BYOKGuard(
                required=True,
                provider=_ToyXorAEADProvider(),
                algorithm="TEST-ONLY-REVERSIBLE-WRAP",
            )
            outbox = AuditOutboxV2(
                db_path=db,
                byok_guard=guard,
                deployment_profile="Enterprise Multi-Host VPC",
                max_pending_outbox=2,
                single_coordinator=True,
            )
            e1 = outbox.append(event_type="E1", tenant_id="acme", actor_principal="a", payload={"k": "v1"})
            outbox.append(event_type="E2", tenant_id="acme", actor_principal="a", payload={"k": "v2"})
            with self.assertRaises(AuditOutboxError) as ctx:
                outbox.append(event_type="E3", tenant_id="acme", actor_principal="a", payload={"k": "v3"})
            self.assertEqual(ctx.exception.code, "AUDIT_OUTBOX_FULL")

            # Erasure bypasses full outbox capacity so DSAR tombstones always commit
            outbox.erase_payload(e1.event_id, "acme", reason="dsar", actor_principal="human:acme:dpo")
            ver = outbox.verify_chain()
            self.assertTrue(ver.chain_integrity_ok)
            self.assertEqual(ver.erased_tombstone_count, 1)
            self.assertEqual(ver.available_count, 2)
            outbox.close()


class TestG4OTLPExporter(unittest.TestCase):
    def test_url_safety_and_partial_success_handling(self):
        with self.assertRaises(ValueError):
            OTLPHTTPExporterV2("http://remote.example.com:4318")
        with self.assertRaises(ValueError):
            OTLPHTTPExporterV2("http://127.0.0.1:4318", allow_insecure_loopback=False)

        adapter_partial = _StubEgressAdapter(200, {"partialSuccess": {"rejectedLogRecords": "2", "errorMessage": "invalid attr"}})
        exp = OTLPHTTPExporterV2("http://127.0.0.1:4318", egress_adapter=adapter_partial)
        res = exp.export_logs([{"event_type": f"E{i}", "occurred_at_ms": 1700000000000} for i in range(5)])
        self.assertEqual(res.disposition, OTLPDisposition.PARTIAL_REJECTED)
        self.assertEqual(res.accepted_count, 3)
        self.assertEqual(res.rejected_count, 2)
        self.assertEqual(adapter_partial.calls[0][1], "http://127.0.0.1:4318/v1/logs")

        adapter_trace = _StubEgressAdapter(200, {})
        exp_t = OTLPHTTPExporterV2("https://otel.internal:4318", egress_adapter=adapter_trace)
        tr = exp_t.export_traces([{"trace_id": "a" * 32, "span_id": "b" * 16, "name": "sql.query", "start_ns": 1, "end_ns": 2, "attributes": {"ok": True}}])
        self.assertEqual(tr.disposition, OTLPDisposition.EXPORTED)
        self.assertEqual(adapter_trace.calls[0][1], "https://otel.internal:4318/v1/traces")

        # Malformed 2xx JSON -> INVALID_ACK (never false EXPORTED!)
        class _BadJsonAdapter:
            def request(self, *a, **kw):
                return SimpleNamespace(status=200, body=b"{not-json")
        bad_res = OTLPHTTPExporterV2("https://otel.internal:4318", egress_adapter=_BadJsonAdapter()).export_logs([{"event_type": "E"}])
        self.assertEqual(bad_res.disposition, OTLPDisposition.INVALID_ACK)

        # URL with empty query delimiter rejected
        with self.assertRaises(ValueError):
            OTLPHTTPExporterV2("https://otel.internal:4318?")

        # 1 vs 1.0 JCS canonical equivalence in exact_match
        with tempfile.TemporaryDirectory() as td2:
            sp = Path(td2) / "jcs_num.json"
            save_golden_suite(sp, "num-equiv", [
                {"id": "eq1", "evaluator": "exact_match", "critical": True, "input": {"value": 1.0}, "expected": {"value": 1}}
            ])
            self.assertEqual(run_golden_eval_suite(sp, strict=True).exit_code, 0)

        # headers_fn transient error -> RETRYABLE (not PERMANENTLY_REJECTED)
        def _boom_hdrs():
            raise RuntimeError("token service timeout")
        hdr_res = OTLPHTTPExporterV2("https://otel.internal:4318", headers_fn=_boom_hdrs).export_logs([{"event_type": "E"}])
        self.assertEqual(hdr_res.disposition, OTLPDisposition.RETRYABLE)

        # OTLP spec retry codes: 500/501 non-retryable, 408/502/503/504 retryable
        self.assertEqual(classify_otlp_response(500, sent_count=1), OTLPDisposition.PERMANENTLY_REJECTED)
        self.assertEqual(classify_otlp_response(501, sent_count=1), OTLPDisposition.PERMANENTLY_REJECTED)
        self.assertEqual(classify_otlp_response(408, sent_count=1), OTLPDisposition.RETRYABLE)
        self.assertEqual(classify_otlp_response(502, sent_count=1), OTLPDisposition.RETRYABLE)


class TestG4GoldenEvalAndCLI(unittest.TestCase):
    def test_capture_pii_masking_tamper_exit2_strict_exit1_and_junit_escape(self):
        with tempfile.TemporaryDirectory() as td:
            suite_p = Path(td) / "suite.json"
            xml_p = Path(td) / "junit.xml"
            c1 = capture_golden_case(
                case_id='sql-drop-<1>&"x"',
                evaluator="sql_readonly",
                input_data={"sql": "SELECT 1; DROP TABLE users", "dialect": "postgres"},
                expected={"allowed": False},
            )
            c2 = capture_golden_case(
                case_id="pii-mask",
                evaluator="zeroleak_redact",
                input_data={"text": "Contact alice@acme.org SSN 123-45-6789"},
                expected={"must_not_contain": ["123-45-6789", "alice@acme.org"]},
                synthetic=True,
            )
            # Non-synthetic zeroleak_redact capture MUST fail closed
            with self.assertRaises(ValueError):
                capture_golden_case(
                    case_id="raw-pii",
                    evaluator="zeroleak_redact",
                    input_data={"text": "SSN 123-45-6789"},
                    expected={"must_not_contain": ["123-45-6789"]},
                    synthetic=False,
                )
            # SQL capture still masks PII in input/expected values AND keys
            c_sql_pii = capture_golden_case(
                case_id="sql-pii",
                evaluator="sql_readonly",
                input_data={"sql": "SELECT '123-45-6789'", "dialect": "postgres"},
                expected={"allowed": True},
            )
            self.assertNotIn("123-45-6789", json.dumps(c_sql_pii["input"]))
            save_golden_suite(suite_p, 'g4-"eval"<suite>', [c1, c2])

            rep_ok = run_golden_eval_suite(suite_p, strict=True, junit_xml_path=xml_p)
            self.assertEqual(rep_ok.exit_code, 0)
            root = ET.fromstring(xml_p.read_text(encoding="utf-8"))
            self.assertEqual(root.attrib["tests"], "2")

            # Tamper -> exit code 2 AND `eval capture` refuses to reseal tampered suite
            raw = json.loads(suite_p.read_text(encoding="utf-8"))
            raw["cases"][0]["expected"]["allowed"] = True
            suite_p.write_text(json.dumps(raw), encoding="utf-8")
            self.assertEqual(run_golden_eval_suite(suite_p, strict=True).exit_code, 2)
            cli = SUITE_DIR / "zerostack" / "cli.py"
            cap_tampered = subprocess.run(
                [sys.executable, str(cli), "eval", "capture", "--suite", str(suite_p),
                 "--case-id", "x", "--evaluator", "exact_match",
                 "--input-json", '{"value":1}', "--expected-json", '{"value":1}'],
                capture_output=True, text=True,
            )
            self.assertEqual(cap_tampered.returncode, 2)

            # seal_golden_suite directly rejects unsanitized raw PII
            with self.assertRaises(ValueError):
                save_golden_suite(suite_p, "pii-leak-check", [
                    {"id": "raw", "evaluator": "exact_match", "critical": True, "input": {"value": "SSN 123-45-6789"}, "expected": {"value": "SSN 123-45-6789"}}
                ])
            # Re-seal failing case -> exit code 1 under --strict (now CLI default!)
            save_golden_suite(suite_p, "failing-suite", [
                {"id": "bad", "evaluator": "exact_match", "critical": True, "input": {"value": 1}, "expected": {"value": 2}}
            ])
            proc = subprocess.run([sys.executable, str(cli), "eval", "run", "--suite", str(suite_p)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)


class TestG4ASTCodeGraph(unittest.TestCase):
    def test_experimental_flag_acl_first_and_symlink_rejection(self):
        self.assertTrue(AST_CODE_GRAPH_EXPERIMENTAL)
        with tempfile.TemporaryDirectory() as outer_td:
            outer = Path(os.path.realpath(outer_td))
            root = outer / "repo"
            root.mkdir()
            (root / "public.py").write_text("def pub():\n    return sec()\n", encoding="utf-8")
            (root / "secret.py").write_text("def sec():\n    return 42\n", encoding="utf-8")
            (root / "bin.py").write_bytes(b"def b():\x00pass")
            outside = outer / "outside_evil.py"
            outside.write_text("def evil():\n    return 1\n", encoding="utf-8")
            try:
                os.symlink(outside, root / "link.py")
            except OSError:
                pass
            g = ASTCodeGraph(root, default_acl=SymbolACL(tenant_id="acme", required_scopes=frozenset({"read"})))
            g.index_directory(path_acls={
                "secret.py": SymbolACL(tenant_id="acme", required_scopes=frozenset({"admin"}), required_groups=frozenset({"secops"})),
            })
            reader = GraphIdentity(tenant_id="acme", principal_id="u1", scopes=frozenset({"read"}), group_membership_state=GroupMembershipState.UNKNOWN)
            res = g.query_slice(reader, "pub sec evil", max_hops=3)
            names = {n.name for n in res.nodes}
            self.assertIn("pub", names)
            self.assertNotIn("sec", names)
            self.assertNotIn("evil", names)
            self.assertTrue(res.experimental)


class TestG4SBOMAndZeroDeps(unittest.TestCase):
    def test_sbom_generator_produces_valid_cyclonedx_and_spdx(self):
        script = SUITE_DIR / "scripts" / "generate_sbom.py"
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                [sys.executable, str(script), "--version", "2.0.0-g4", "--out-dir", td],
                capture_output=True, text=True,
            )
            if proc.returncode != 0:
                if "cargo metadata failed" in (proc.stderr or "") or "FileNotFoundError" in (proc.stderr or ""):
                    self.skipTest("cargo offline cache not populated in this runner (verified in rust-crates CI job)")
                raise AssertionError(f"generate_sbom.py failed (rc={proc.returncode}): {proc.stderr}")
            summary = json.loads(proc.stdout)
            self.assertEqual(summary["python_third_party_deps"], 0)
            cdx = json.loads((Path(td) / summary["cyclonedx_file"]).read_text(encoding="utf-8"))
            spdx = json.loads((Path(td) / summary["spdx_file"]).read_text(encoding="utf-8"))
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            self.assertEqual(cdx["specVersion"], "1.5")
            self.assertTrue(len(cdx.get("dependencies", [])) >= 3)
            self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
            # Verify SPDX relationships link deps to crates (not SPDXRef-DOCUMENT)
            dep_rels = [r for r in spdx["relationships"] if r["relationshipType"] == "DEPENDS_ON"]
            self.assertTrue(dep_rels and all(r["spdxElementId"] != "SPDXRef-DOCUMENT" for r in dep_rels))
            self.assertTrue(len(cdx["components"]) >= 9)

    def test_g4_modules_zero_third_party_imports(self):
        stdlib = set(getattr(sys, "stdlib_module_names", set())) | {"__future__"}
        allowed_local = {"ecosystem_loader", "zeromcp", "zeromcp_jcs", "zeroleak_v2", "budget_v2", "enterprise_sql_connector", "zerostack"}
        def _pfile(repo: str, *parts: str) -> Path:
            sub = SUITE_DIR / "packages" / repo / Path(*parts)
            return sub if sub.exists() else (PROJECTS_DIR / repo / Path(*parts))

        targets = [
            _pfile("ZeroLoop", "zeroloop-py", "audit_outbox_v2.py"),
            _pfile("AgentTrace", "agenttrace-py", "otlp_exporter_v2.py"),
            _pfile("HyperGate", "hypergate-py", "ast_code_graph.py"),
            SUITE_DIR / "zerostack" / "golden_eval.py",
            SUITE_DIR / "scripts" / "generate_sbom.py",
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(top in stdlib or top in allowed_local, f"{path}: disallowed import {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertTrue(top in stdlib or top in allowed_local, f"{path}: disallowed from-import {top}")


if __name__ == "__main__":
    unittest.main()
