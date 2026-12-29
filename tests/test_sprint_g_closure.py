#!/usr/bin/env python3
"""Sprint G — Surgical Tag-Readiness Closure Verification Suite (ZS-01, Astra-02, ZS-F-01..05)."""

from __future__ import annotations

import http.client
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, List

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    GatewayValidationError,
    PrivateGatewayV2Server,
    UpstreamAttemptResult,
    mask_provider_request,
    validate_bedrock_converse_request,
    validate_openai_responses_request,
    validate_vertex_request,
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
        account_or_project="acct-g",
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


class TestSprintGClosure(unittest.TestCase):
    def test_01_zs_f_01_cloud_allowlists_and_fail_closed_masking(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())

        # Bedrock: promptVariables & requestMetadata must be masked; s3Location & unknown keys rejected
        bm = mask_provider_request(
            {
                "messages": [{"role": "user", "content": [{"text": "hi"}]}],
                "promptVariables": {"customer": {"text": "alice@acme.org"}},
                "requestMetadata": {"owner_ssn": "123-45-6789"},
            },
            "bedrock",
            masker,
            "tid-gb",
        )
        bdump = json.dumps(bm)
        self.assertNotIn("alice@acme.org", bdump)
        self.assertNotIn("123-45-6789", bdump)

        with self.assertRaises(GatewayValidationError) as ctx:
            validate_bedrock_converse_request(
                {"messages": [{"role": "user", "content": [{"document": {"source": {"s3Location": {"uri": "s3://bucket/key"}}}}]}]},
                "/model/anthropic.claude-v3/converse",
            )
        self.assertEqual(ctx.exception.code, "REMOTE_URL_FORBIDDEN")

        with self.assertRaises(GatewayValidationError) as ctx2:
            validate_bedrock_converse_request({"messages": [], "unexpectedField": "x"}, "/model/m/converse")
        self.assertEqual(ctx2.exception.code, "REQUEST_FIELD_DENIED")

        # Vertex: labels masked; cachedContent, fileData.fileUri, googleSearchRetrieval, codeExecution rejected
        vm = mask_provider_request(
            {
                "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
                "labels": {"contact": "bob@corp.com"},
            },
            "vertex",
            masker,
            "tid-gv",
        )
        self.assertNotIn("bob@corp.com", json.dumps(vm))

        for bad_v, code in [
            ({"contents": [], "cachedContent": "projects/p/cachedContents/1"}, "RETENTION_STATEFUL_FORBIDDEN"),
            ({"contents": [{"parts": [{"fileData": {"fileUri": "gs://b/file.pdf"}}]}]}, "REMOTE_URL_FORBIDDEN"),
            ({"contents": [], "tools": [{"googleSearchRetrieval": {}}]}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"contents": [], "tools": [{"codeExecution": {}}]}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"contents": [], "bogusKey": 1}, "REQUEST_FIELD_DENIED"),
        ]:
            with self.assertRaises(GatewayValidationError) as vctx:
                validate_vertex_request(bad_v, "/v1/projects/p/locations/us/publishers/google/models/gemini-2.5-flash:generateContent")
            self.assertEqual(vctx.exception.code, code)

        # Vertex OpenAPI chat completions MUST route through validate_openai_chat_request
        v_openapi = "/v1/projects/p/locations/us/endpoints/openapi/chat/completions"
        with self.assertRaises(GatewayValidationError) as vo1:
            validate_vertex_request({"model": "g", "store": True, "messages": [{"role": "user", "content": "hi"}]}, v_openapi)
        self.assertEqual(vo1.exception.code, "RETENTION_STORE_FORBIDDEN")
        with self.assertRaises(GatewayValidationError) as vo2:
            validate_vertex_request(
                {"model": "g", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://evil.example/a.png"}}]}]},
                v_openapi,
            )
        self.assertIn(vo2.exception.status, (400, 403))

        # OpenAI Responses: conversation, prompt, unknown keys blocked; safety_identifier & prompt_cache_key masked
        for bad_r, code in [
            ({"model": "gpt-4o", "conversation": "conv_123", "input": "hi"}, "RETENTION_STATEFUL_FORBIDDEN"),
            ({"model": "gpt-4o", "prompt": {"id": "pmpt_1"}, "input": "hi"}, "RETENTION_STATEFUL_FORBIDDEN"),
            ({"model": "gpt-4o", "unknown_extra": "secret", "input": "hi"}, "REQUEST_FIELD_DENIED"),
        ]:
            with self.assertRaises(GatewayValidationError) as rctx:
                validate_openai_responses_request(bad_r)
            self.assertEqual(rctx.exception.code, code)

        rm = mask_provider_request(
            {
                "model": "gpt-4o-mini",
                "input": "hi",
                "safety_identifier": "234-56-7890",
                "prompt_cache_key": "carol@acme.org",
            },
            "openai_responses",
            masker,
            "tid-gr",
        )
        rdump = json.dumps(rm)
        self.assertNotIn("234-56-7890", rdump)
        self.assertNotIn("carol@acme.org", rdump)

        # JSON-encoded tool arguments with PII in KEY must fail closed (400 REQUEST_INVALID)
        with self.assertRaises(GatewayValidationError) as kctx:
            mask_provider_request(
                {
                    "model": "gpt-4o-mini",
                    "input": [{"type": "function_call", "name": "f", "arguments": '{"alice@acme.org": "v"}'}],
                },
                "openai_responses",
                masker,
                "tid-gk",
            )
        self.assertEqual(kctx.exception.status, 400)

    def test_02_zs_f_02_open_stream_norm_path_and_azure_responses(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        bp1 = "/model/anthropic.claude-a/converse-stream"
        bp2 = "/model/anthropic.claude-b/converse-stream"
        vp2 = "/v1/projects/p/locations/us/publishers/google/models/gemini-2:streamGenerateContent"
        az_r = "/openai/deployments/dep-resp/responses"

        seen_routes: List[str] = []

        def _stream_tx(r: str, p: str, b: dict, h: dict):
            seen_routes.append(r)
            if p == "bedrock":
                return iter([{"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "ok"}}}])
            if p == "vertex":
                return iter([{"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}])
            return iter([{"type": "response.output_text.delta", "delta": "ok"}])

        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((
                _make_ret("br-1", "bedrock", bp1, "claude-a"),
                _make_ret("br-2", "bedrock", bp2, "claude-b"),
                _make_ret("vx-2", "vertex", vp2, "gemini-2"),
                _make_ret("az-r", "azure_openai", az_r, "gpt-4o-mini"),
            )),
            route_selector=lambda p, b, np="": {bp1: "br-1", bp2: "br-2", vp2: "vx-2", az_r: "az-r"}.get(np, ""),
            route_account_resolver=lambda r: "acct-g",
            upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(200, {"id": "resp_1", "output": []}, {}),
            stream_transport=_stream_tx,
            transport_enforces_egress=True,
            masker=masker,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )

        # Bedrock multi-route streaming must select br-2 via norm_path
        r_br = disp.open_stream("POST", bp2, {"messages": [{"role": "user", "content": [{"text": "hi"}]}]})
        self.assertIsInstance(r_br, tuple)
        list(r_br[1])
        r_br[3](True, None, [])
        self.assertEqual(seen_routes[-1], "br-2")

        # Vertex streaming must select vx-2 via norm_path
        r_vx = disp.open_stream("POST", f"{vp2}?alt=sse", {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]})
        self.assertIsInstance(r_vx, tuple)
        list(r_vx[1])
        r_vx[3](True, None, [])
        self.assertEqual(seen_routes[-1], "vx-2")

        # Azure /responses non-streaming & streaming must validate as Responses & unmask with _CloudEventStreamUnmasker
        r_az_ns = disp.dispatch(
            "POST", f"{az_r}?api-version=2025-03-01-preview",
            {"instructions": "sys", "input": "hello"},
        )
        self.assertEqual(r_az_ns.status, 200, r_az_ns.body)
        r_az_st = disp.open_stream(
            "POST", f"{az_r}?api-version=2025-03-01-preview",
            {"instructions": "sys", "input": "hello", "stream": True},
        )
        self.assertIsInstance(r_az_st, tuple)
        evs = list(r_az_st[1])
        r_az_st[3](True, None, evs)
        self.assertEqual(seen_routes[-1], "az-r")
        self.assertEqual(evs[0]["delta"], "ok")

    def test_03_zs_f_03_killswitch_dir_loader_and_enforcement(self) -> None:
        from killswitch_v2 import KillswitchState, compute_killswitch_state_digest, sign_killswitch_envelope

        with tempfile.TemporaryDirectory() as td:
            cfg_dir = Path(td) / "cfg"
            ks_dir = Path(td) / "ks"
            ks_dir.mkdir()
            scaffold_level(cfg_dir, 1)
            ret_p = cfg_dir / "retention_policy.json"
            data = json.loads(ret_p.read_text(encoding="utf-8"))
            now_ms = int(time.time() * 1000)
            for r in data["routes"]:
                r["verified_at_ms"] = now_ms - 1000
                r["expires_at_ms"] = now_ms + 3600_000
            ret_p.write_text(json.dumps(data), encoding="utf-8")

            base_env = {
                "OPENAI_ACCOUNT_ID": "acct-g",
                "ANTHROPIC_ACCOUNT_ID": "acct-ag",
                "ZDR_ATTESTATION_REF": "zdr-real-2026",
                "APPROVED_PROVIDER_CIDR": "10.0.0.0/8",
                "OPENAI_API_KEY": "sk-test",
                "ANTHROPIC_API_KEY": "sk-ant-test",
                "TENANT_ID": "tenant-g",
                "ZEROMCP_AUTH_SECRET": "sprint-g-hs256-secret-0123456789abcdef",
                "ZEROSTACK_KILLSWITCH_DIR": str(ks_dir),
            }

            # Missing keyring MUST fail closed
            d_miss, v_miss = build_gateway_from_config_dir(cfg_dir, env=base_env, allow_unbudgeted=True, validate_only=True)
            self.assertIsNone(d_miss)
            self.assertFalse(v_miss.ready)
            self.assertTrue(any("killswitch" in e.lower() for e in v_miss.errors), v_miss.errors)

            # validate_only=True with secret MUST succeed WITHOUT creating ks_high_water.db
            ks_secret = "ks-hmac-secret-at-least-32-bytes-0001"
            env_ks = dict(base_env, ZEROSTACK_KILLSWITCH_SECRET=ks_secret, ZEROSTACK_KILLSWITCH_KID="k1")
            d_val, v_val = build_gateway_from_config_dir(cfg_dir, env=env_ks, allow_unbudgeted=True, validate_only=True)
            self.assertIsNone(d_val)
            self.assertTrue(v_val.ready, v_val.errors)
            self.assertFalse((ks_dir / "ks_high_water.db").exists())

            # Write signed global kill envelope -> live build MUST load it and block requests with 503
            dig = compute_killswitch_state_digest(
                scope_type="global", scope_id="all", active_killed=True, generation=1, reason="emergency-halt",
            )
            st = KillswitchState(
                scope_type="global", scope_id="all", active_killed=True, generation=1,
                issued_at_ms=now_ms, lease_expires_at_ms=now_ms + 60_000, reason="emergency-halt", state_digest=dig,
            )
            env_obj = sign_killswitch_envelope(st, ks_secret.encode("utf-8"), "k1", lease_duration_ms=60_000)
            (ks_dir / "global.envelope.json").write_text(json.dumps(env_obj), encoding="utf-8")

            disp, val = build_gateway_from_config_dir(cfg_dir, env=env_ks, allow_unbudgeted=True, allow_unauth_loopback=True)
            try:
                self.assertIsNotNone(disp)
                self.assertTrue(val.ready, val.errors)
                res = disp.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
                self.assertEqual(res.status, 503, res.body)
                self.assertEqual(res.body["error"]["code"], "KILLSWITCH_ACTIVE")
            finally:
                ks = getattr(disp, "_killswitch", None)
                if ks is not None:
                    ks.close()

    def test_04_zs_f_04_live_gateway_outbox_otlp_and_pg_short_circuit(self) -> None:
        from audit_outbox_v2 import AuditOutboxV2
        from otlp_exporter_v2 import OTLPHTTPExporterV2

        received_paths: List[str] = []
        received_bodies: List[str] = []

        class _MockOTLP(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                received_paths.append(self.path)
                received_bodies.append(self.rfile.read(ln).decode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        collector = ThreadingHTTPServer(("127.0.0.1", 0), _MockOTLP)
        c_port = collector.server_address[1]
        threading.Thread(target=collector.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                ob = AuditOutboxV2(
                    db_path=str(Path(td) / "aud.db"),
                    deployment_profile="Solo/Local",
                    allow_plaintext_local=True,
                    single_coordinator=True,
                )
                exp = OTLPHTTPExporterV2(f"http://127.0.0.1:{c_port}", service_name="zerostack-test")
                disp = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((_make_ret("r-oa", "openai", "/v1/chat/completions", "gpt-4o-mini"),)),
                    route_selector=lambda p, b, np="": "r-oa",
                    route_account_resolver=lambda r: "acct-g",
                    upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(200, {"ok": True}, {}),
                    transport_enforces_egress=True,
                    audit_outbox=ob,
                    otlp_exporter=exp,
                    require_auth=True,
                    allow_unbudgeted=True,
                    clock_ms=lambda: 5000,
                )
                srv = PrivateGatewayV2Server(disp, host="127.0.0.1", port=0)
                srv.start()
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                    conn.request("POST", "/v1/chat/completions", body=b'{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}', headers={"Content-Type": "application/json"})
                    resp = conn.getresponse()
                    resp.read()
                    conn.close()
                    self.assertEqual(resp.status, 401)
                finally:
                    srv.stop()

                relay = OutboxOTLPRelay(ob, exp)
                shipped = relay.flush_once()
                self.assertEqual(shipped, 1)
                self.assertEqual(ob.outbox_state_counts().get("EXPORTED", 0), 1)
                self.assertTrue(any("/v1/logs" in p for p in received_paths), received_paths)
                self.assertTrue(any("GATEWAY_AUTH_DENIED" in b for b in received_bodies), received_bodies)
                ob.close()
        finally:
            collector.shutdown()
            collector.server_close()

        # Verify AuditOutboxV2._init_schema() short-circuits Postgres DDL when tables & columns exist
        ddl_calls: List[str] = []

        class _FakePgTx:
            is_postgres = True
            def execute_raw(self, sql, params=()):
                ddl_calls.append(sql)
            def fetchall(self, sql, params=()):
                if "information_schema.tables" in sql:
                    return [(params[0],), (params[1],)]
                if "information_schema.columns" in sql:
                    return [("claim_token",), ("claim_expires_at_ms",)]
                return []
            def fetchone(self, sql, params=()):
                return None

        class _FakePgBackend:
            def transaction(self):
                import contextlib
                return contextlib.nullcontext(_FakePgTx())

        fake_ob = AuditOutboxV2(
            pg_backend=_FakePgBackend(),
            deployment_profile="Solo/Local",
            allow_plaintext_local=True,
        )
        self.assertEqual(ddl_calls, [], f"Expected zero DDL calls on pre-created PG role, got {ddl_calls}")
        fake_ob.close()

    def test_05_zs_f_05_reason_and_dockerignore_and_helm_otlp_guards(self) -> None:
        # v.reason must appear in POLICY_DENIED response
        zg = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True, say="blocked-by-sprint-g-policy")
        ])
        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_make_ret("r-oa", "openai", "/v1/chat/completions", "gpt-4o-mini"),)),
            route_selector=lambda p, b, np="": "r-oa",
            route_account_resolver=lambda r: "acct-g",
            upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(200, {"ok": True}, {}),
            transport_enforces_egress=True,
            guard_engine=zg,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )
        res = disp.dispatch(
            "POST", "/v1/chat/completions",
            {"model": "gpt-4o-mini", "messages": [{"role": "assistant", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "external_send", "arguments": '{"s":"[SSN_1]"}'}}]}]},
        )
        self.assertEqual(res.status, 403)
        self.assertIn("blocked-by-sprint-g-policy", res.body["error"]["message"])

        # .dockerignore recursive patterns
        di = (SUITE_ROOT / ".dockerignore").read_text(encoding="utf-8")
        for pat in ("**/.env", "**/.env.*", "**/*.env", "**/*.pem", "**/*.key", "**/*.db", "deploy/config/"):
            self.assertIn(pat, di)

        # Helm otlpEgressCidrs negative guards
        helm_bin = shutil.which("helm")
        if helm_bin:
            chart_dir = SUITE_ROOT / "deploy" / "helm" / "zerostack"
            base = [
                helm_bin, "template", "zs-g", str(chart_dir),
                "--set", "persistence.enabled=true",
                "--set", "gatewayConfig.verifiedAtMs=1767225600000",
                "--set", "gatewayConfig.expiresAtMs=1830297600000",
                "--set", "gatewayConfig.approvedProviderCidrs={10.0.0.0/8}",
            ]
            for extra in (
                ["--set", "networkPolicy.otlpEgressCidrs={0.0.0.0/0}"],
                ["--set", "networkPolicy.otlpEgressCidrs={::/0}"],
                ["--set", "otelSidecar.externalOtlpEndpoint=https://siem.example:4318"],
            ):
                r = subprocess.run(base + extra, capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0, f"Helm should fail on {extra}")
            # Valid external OTLP endpoint + scoped CIDR + custom model overrides must render
            r_ok = subprocess.run(
                base + [
                    "--set", "otelSidecar.externalOtlpEndpoint=https://siem.internal:4318",
                    "--set", "networkPolicy.otlpEgressCidrs={10.20.0.0/16}",
                    "--set", "gatewayConfig.openaiModel=gpt-4.1-mini",
                    "--set", "gatewayConfig.openaiInputMicroUsdPer1k=400",
                    "--set", "gatewayConfig.openaiOutputMicroUsdPer1k=1600",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertIn("gpt-4.1-mini", r_ok.stdout)
            self.assertIn("10.20.0.0/16", r_ok.stdout)


if __name__ == "__main__":
    unittest.main()
