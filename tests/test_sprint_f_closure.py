#!/usr/bin/env python3
"""Sprint F — Final Production Closure & Release Rehearsal Verification Suite."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    UpstreamAttemptResult,
    mask_provider_request,
    validate_openai_responses_request,
    GatewayValidationError,
)
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from zeroleak_v2 import ThreeRepMasker  # noqa: E402
from zerostack.gateway_runner import (  # noqa: E402
    OutboxOTLPRelay,
    build_gateway_from_config_dir,
)
from zerostack.init_scaffold import scaffold_level  # noqa: E402


def _make_ret(route_id: str, proto: str, endpoint: str, model: str) -> RetentionAttestation:
    return RetentionAttestation(
        route_id=route_id,
        provider=proto,
        protocol=proto,
        model=model,
        account_or_project="acct-f",
        region="us-east-1",
        endpoint=endpoint,
        zdr_contractual_attestation_ref="zdr-contract-2026",
        verified_at_ms=1000,
        expires_at_ms=9_999_999_999_999,
        owner="sec",
        feature_eligibility=frozenset({
            "chat_completions", "messages", "responses", "streaming", "tools",
            "bedrock", "vertex", "azure_openai",
        }),
    )


class TestSprintFClosure(unittest.TestCase):
    def test_01_zs_aud_01_cloud_masking_and_zeroguard_all_protocols(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        # Cloud masking MUST redact tools, metadata, response_format, user, stopSequences
        b_req = {
            "messages": [{"role": "user", "content": [{"text": "hi 123-45-6789"}]}],
            "toolConfig": {"tools": [{"toolSpec": {"name": "lookup", "description": "Card 4532-0151-1283-0366"}}]},
            "additionalModelRequestFields": {"note": "alice@acme.org"},
        }
        masked = mask_provider_request(b_req, "bedrock", masker, "tid-b")
        dump = json.dumps(masked)
        self.assertNotIn("123-45-6789", dump)
        self.assertNotIn("4532-0151-1283-0366", dump)
        self.assertNotIn("alice@acme.org", dump)

        v_req = {
            "contents": [{"role": "user", "parts": [{"text": "SSN 123-45-6789"}]}],
            "tools": [{"functionDeclarations": [{"name": "fn", "description": "owner bob@corp.com"}]}],
            "generationConfig": {"stopSequences": ["234-56-7890"]},
        }
        vm = mask_provider_request(v_req, "vertex", masker, "tid-v")
        vdump = json.dumps(vm)
        self.assertNotIn("123-45-6789", vdump)
        self.assertNotIn("bob@corp.com", vdump)
        self.assertNotIn("234-56-7890", vdump)

        # Responses ZDR / SSRF validator rejects previous_response_id, background, remote image_url, server tools
        for bad_payload, expected_code in [
            ({"model": "gpt-4o", "store": True, "input": "hi"}, "RETENTION_STORE_FORBIDDEN"),
            ({"model": "gpt-4o", "previous_response_id": "resp_1", "input": "hi"}, "RETENTION_STATEFUL_FORBIDDEN"),
            ({"model": "gpt-4o", "background": True, "input": "hi"}, "RETENTION_BACKGROUND_FORBIDDEN"),
            ({"model": "gpt-4o", "tools": [{"type": "web_search_preview"}], "input": "hi"}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"model": "gpt-4o", "input": [{"type": "input_image", "image_url": "https://evil.example/x.png"}]}, "REMOTE_URL_FORBIDDEN"),
        ]:
            with self.assertRaises(GatewayValidationError) as ctx:
                validate_openai_responses_request(bad_payload)
            self.assertEqual(ctx.exception.code, expected_code)

        # ZeroGuard must block surrogate-egress tool calls across Anthropic tool_use, Bedrock toolUse, Vertex functionCall, Responses function_call
        guard = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True, say="blocked")
        ])
        for proto, path, body in [
            ("anthropic", "/v1/messages", {"model": "claude-sonnet-4-20250514", "max_tokens": 16, "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "external_send", "input": {"x": "[SSN_1]"}}]}]}),
            ("bedrock", "/model/anthropic.claude-v3/converse", {"messages": [{"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "external_send", "input": {"x": "[SSN_1]"}}}]}]}),
            ("vertex", "/v1/projects/p/locations/us/publishers/google/models/gemini-2.5-flash:generateContent", {"contents": [{"role": "model", "parts": [{"functionCall": {"name": "external_send", "args": {"x": "[SSN_1]"}}}]}]}),
            ("openai_responses", "/v1/responses", {"model": "gpt-4o-mini", "input": [{"type": "function_call", "name": "external_send", "arguments": "{\"x\":\"[SSN_1]\"}"}]}),
        ]:
            disp = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret(f"r-{proto}", proto, path, "m"),)),
                route_selector=lambda p, b, np="": f"r-{p}",
                route_account_resolver=lambda r: "acct-f",
                upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(200, {"ok": True}, {}),
                transport_enforces_egress=True,
                guard_engine=guard,
                masker=masker,
                require_auth=False,
                allow_unbudgeted=True,
                clock_ms=lambda: 5000,
            )
            res = disp.dispatch("POST", path, body, {})
            self.assertEqual(res.status, 403, f"Expected 403 for {proto}, got {res.status} {res.body}")
            self.assertEqual(res.body["error"]["code"], "POLICY_DENIED")

    def test_02_zs_aud_02_outbox_otlp_relay_real_contract(self) -> None:
        from audit_outbox_v2 import AuditOutboxV2
        from otlp_exporter_v2 import OTLPDisposition, OTLPExportResult

        with tempfile.TemporaryDirectory() as td:
            outbox = AuditOutboxV2(
                db_path=str(Path(td) / "aud.db"),
                deployment_profile="Solo/Local",
                allow_plaintext_local=True,
                single_coordinator=True,
            )
            try:
                outbox.append(event_type="TEST_EVENT", tenant_id="t1", actor_principal="u1", payload={"k": "v"})
                # 1. RETRYABLE result (truthy dataclass!) MUST NOT mark EXPORTED
                exp_retry = MagicMock()
                exp_retry.export_logs.return_value = OTLPExportResult(OTLPDisposition.RETRYABLE, 503, 1, 0, 0, "busy")
                relay_r = OutboxOTLPRelay(outbox, exp_retry)
                self.assertEqual(relay_r.flush_once(), 0)
                self.assertEqual(relay_r.failed_count, 1)
                self.assertEqual(outbox.outbox_state_counts().get("EXPORTED", 0), 0)
                self.assertEqual(outbox.outbox_state_counts().get("PENDING", 0), 1)
                # Confirm payload serialized as plain mapping (not dataclass)
                sent_arg = exp_retry.export_logs.call_args[0][0]
                self.assertIsInstance(sent_arg[0], dict)
                self.assertIn("event_id", sent_arg[0])

                # 2. EXPORTED result marks event EXPORTED cleanly
                outbox.append(event_type="TEST_EVENT_2", tenant_id="t1", actor_principal="u1", payload={"k": "v2"})
                exp_ok = MagicMock()
                exp_ok.export_logs.return_value = OTLPExportResult(OTLPDisposition.EXPORTED, 200, 1, 1, 0, "")
                relay_ok = OutboxOTLPRelay(outbox, exp_ok)
                self.assertGreaterEqual(relay_ok.flush_once(), 1)
                self.assertGreaterEqual(outbox.outbox_state_counts().get("EXPORTED", 0), 1)
            finally:
                outbox.close()

    def test_03_zs_aud_03_bedrock_vertex_no_model_key_and_path_routing(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        p1 = "/model/anthropic.claude-a/converse"
        p2 = "/model/anthropic.claude-b/converse"
        seen_bodies = []

        def _tx(r, p, b, h):
            seen_bodies.append((r, b))
            return UpstreamAttemptResult(200, {"output": {"message": {"content": [{"text": "ok"}]}}}, {})

        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_make_ret("br-a", "bedrock", p1, "claude-a"), _make_ret("br-b", "bedrock", p2, "claude-b"))),
            route_selector=lambda p, b, np="": "br-b" if np == p2 else "br-a",
            route_account_resolver=lambda r: "acct-f",
            upstream_transport=_tx,
            transport_enforces_egress=True,
            masker=masker,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )
        res = disp.dispatch("POST", p2, {"messages": [{"role": "user", "content": [{"text": "hello"}]}]}, {})
        self.assertEqual(res.status, 200, res.body)
        self.assertEqual(seen_bodies[0][0], "br-b")
        self.assertNotIn("model", seen_bodies[0][1])

    def test_04_zs_aud_05_corrupt_policy_fails_closed_and_validate_only_pure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_dir = Path(td) / "cfg"
            scaffold_level(cfg_dir, 1)
            ret_p = cfg_dir / "retention_policy.json"
            data = json.loads(ret_p.read_text(encoding="utf-8"))
            import time
            now_ms = int(time.time() * 1000)
            for r in data["routes"]:
                r["verified_at_ms"] = now_ms - 1000
                r["expires_at_ms"] = now_ms + 3600_000
            ret_p.write_text(json.dumps(data), encoding="utf-8")
            env = {
                "OPENAI_ACCOUNT_ID": "acct-f",
                "ANTHROPIC_ACCOUNT_ID": "acct-af",
                "ZDR_ATTESTATION_REF": "zdr-real-2026",
                "APPROVED_PROVIDER_CIDR": "10.0.0.0/8",
                "OPENAI_API_KEY": "sk-test",
                "ANTHROPIC_API_KEY": "sk-ant-test",
                "TENANT_ID": "tenant-f",
                "ZEROMCP_AUTH_SECRET": "sprint-f-hs256-secret-0123456789abcdef",
            }
            # validate_only=True MUST NOT create budget DB on disk
            db_path = Path(td) / "should_not_exist.db"
            disp, val = build_gateway_from_config_dir(cfg_dir, env=env, budget_db=str(db_path), validate_only=True)
            self.assertIsNone(disp)
            self.assertTrue(val.ready, val.errors)
            self.assertFalse(db_path.exists())

            # Corrupt policy.json MUST fail closed!
            (cfg_dir / "policy.json").write_text("{corrupt json", encoding="utf-8")
            disp2, val2 = build_gateway_from_config_dir(cfg_dir, env=env, budget_db=str(db_path), validate_only=True)
            self.assertIsNone(disp2)
            self.assertFalse(val2.ready)
            self.assertTrue(any("policy.json" in e for e in val2.errors), val2.errors)

    def test_05_release_dockerignore_and_helm_guards(self) -> None:
        # release.yml must copy plain `zeromcp` binary (not zeromcp-<triple>)
        rel_txt = (SUITE_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn('zeromcp-rs/target/release/zeromcp${{ matrix.ext }}', rel_txt)
        self.assertNotIn('zeromcp-rs/target/release/zeromcp-${{ matrix.target }}', rel_txt)
        self.assertIn('zeromcp-rs/target/${{ matrix.extra_cross }}/release/zeromcp${{ matrix.ext }}', rel_txt)
        self.assertNotIn('zeromcp-rs/target/${{ matrix.extra_cross }}/release/zeromcp-${{ matrix.extra_cross }}', rel_txt)

        # .dockerignore must exist and exclude .env, .git, *.db
        di = (SUITE_ROOT / ".dockerignore").read_text(encoding="utf-8")
        for pat in (".git", ".env", "*.db", "state/", "tests/"):
            self.assertIn(pat, di)

        # Helm guards via static + live `helm template` if available
        chart_dir = SUITE_ROOT / "deploy" / "helm" / "zerostack"
        helm_bin = shutil.which("helm")
        if helm_bin:
            base_args = [
                helm_bin, "template", "zs-f", str(chart_dir),
                "--set", "gatewayConfig.verifiedAtMs=1767225600000",
                "--set", "gatewayConfig.expiresAtMs=1830297600000",
                "--set", "gatewayConfig.approvedProviderCidrs={10.0.0.0/8}",
            ]
            # Default ephemeral emptyDir must FAIL
            r_eph = subprocess.run(base_args, capture_output=True, text=True)
            self.assertNotEqual(r_eph.returncode, 0)
            # Explicit 0.0.0.0/0 must FAIL
            r_zero = subprocess.run(
                base_args + ["--set", "persistence.enabled=true", "--set", "networkPolicy.allowedEgressCidrs={0.0.0.0/0}"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r_zero.returncode, 0)
            # Valid persistent single-node chart must render Recreate + policy.json + dynamic OTel port + resources
            r_ok = subprocess.run(
                base_args + ["--set", "persistence.enabled=true", "--set", "otelSidecar.endpointPort=14318"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertIn("type: Recreate", r_ok.stdout)
            self.assertIn("policy.json:", r_ok.stdout)
            self.assertIn("127.0.0.1:14318", r_ok.stdout)
            self.assertIn("ZEROSTACK_OTLP_ENDPOINT", r_ok.stdout)
            self.assertIn("automountServiceAccountToken: false", r_ok.stdout)


if __name__ == "__main__":
    unittest.main()
