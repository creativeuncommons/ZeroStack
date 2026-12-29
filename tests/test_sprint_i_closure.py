#!/usr/bin/env python3
"""Sprint I — Final Surgical P1 Closure Verification Suite (H-01..05, H-08, H-10, ZS-H-01..05, ZS-H-07)."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from budget_v2 import BudgetLedgerV2  # noqa: E402
from egress_policy import EgressError, EgressPolicy, EgressPostFirstByteError, EgressRule, PinnedEgressHTTPAdapter  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    GatewayValidationError,
    UpstreamAttemptResult,
    _CloudEventStreamUnmasker,
    parse_sse_byte_stream,
    validate_anthropic_messages_request,
    validate_bedrock_converse_request,
    validate_openai_chat_request,
    validate_openai_responses_request,
    validate_vertex_request,
)
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from zeroleak_v2 import ThreeRepMasker  # noqa: E402
from zerostack.gateway_runner import compute_usage_micro_usd, estimate_request_micro_usd  # noqa: E402


def _make_ret(route_id: str, protocol: str, endpoint: str, model: str, feat: str) -> RetentionAttestation:
    return RetentionAttestation(
        route_id=route_id,
        provider=protocol,
        protocol=protocol,
        endpoint=endpoint,
        model=model,
        region="us",
        account_or_project="acct-i",
        owner="sec",
        zdr_contractual_attestation_ref="zdr-i",
        verified_at_ms=1000,
        expires_at_ms=999_999_999,
        feature_eligibility=frozenset({feat, "streaming", "tools"}),
    )


class TestSprintIClosure(unittest.TestCase):
    def test_01_h_01_responses_stream_real_event_names_split_json_escaping(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        tid = "trace-h01"
        raw_val = 'He said "hi" \\ bye'
        masked_text = masker.engine.vault.get_or_create_token(tid, raw_val, "SECRET")
        seen_kinds: list[str] = []

        def _auth(_tid: str, _tok: str, fk: str) -> bool:
            seen_kinds.append(fk)
            return True

        u = _CloudEventStreamUnmasker(masker.engine, tid, "openai_responses", disclosure_authorizer=_auth)
        frag_all = json.dumps({"note": masked_text}, separators=(",", ":"))
        mid = len(frag_all) // 2
        # Split directly across the surrogate token!
        self.assertEqual(
            u.process_event({"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_1", "delta": frag_all[:mid]}),
            [],
        )
        self.assertEqual(
            u.process_event({"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_1", "delta": frag_all[mid:]}),
            [],
        )
        out = u.process_event({"type": "response.function_call_arguments.done", "output_index": 0, "item_id": "fc_1"})
        self.assertEqual(len(out), 2, out)
        self.assertEqual(out[0]["type"], "response.function_call_arguments.delta")
        self.assertEqual(out[1]["type"], "response.function_call_arguments.done")
        self.assertEqual(json.loads(out[0]["delta"])["note"], raw_val)
        self.assertEqual(json.loads(out[1]["arguments"])["note"], raw_val)
        self.assertIn("tool_arg", seen_kinds)

    def test_02_zs_h_01_h_03_h_04_h_05_media_allowlists_bedrock_vertex_chat_anthropic(self) -> None:
        # Responses: tab/CR/LF scheme evasion, input_audio, non-null image_url -> all 403
        for bad in (
            {"model": "gpt-4o-mini", "input": [{"type": "input_image", "image_url": "ht\ttps://evil.example/x.png"}]},
            {"model": "gpt-4o-mini", "input": [{"image_url": "da\tta:image/png;base64,AAAA"}]},
            {"model": "gpt-4o-mini", "input": [{"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}]},
            {"model": "gpt-4o-mini", "input": [{"image_url": {"url": "relative/not-allowed"}}]},
        ):
            with self.assertRaises(GatewayValidationError) as ctx:
                validate_openai_responses_request(bad)
            self.assertEqual(ctx.exception.status, 403, bad)

        # Bedrock: systemTool in toolConfig.tools & additionalModelRequestFields + image/video blocks
        for bad_br in (
            {"messages": [], "toolConfig": {"tools": [{"systemTool": {"name": "nova_grounding"}}]}},
            {"messages": [], "additionalModelRequestFields": {"systemTool": {"name": "grounding"}}},
            {"messages": [{"role": "user", "content": [{"image": {"format": "png"}}]}]},
            {"messages": [{"role": "user", "content": [{"video": {"format": "mp4"}}]}]},
        ):
            with self.assertRaises(GatewayValidationError) as ctx:
                validate_bedrock_converse_request(bad_br, "/model/anthropic.claude/converse")
            self.assertEqual(ctx.exception.status, 403, bad_br)

        # Vertex: snake_case function_declarations & function_call blocked by ZeroGuard
        zg = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], say="blocked")
        ])
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        disp_v = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_make_ret("vtx", "vertex", "/v1/projects/p/locations/us-central1/publishers/google/models/gemini:generateContent", "gemini-2.0-flash", "vertex"),)),
            route_selector=lambda p, b, np="": "vtx",
            route_account_resolver=lambda r: "acct-i",
            upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(status=200, headers={}, body={"candidates": []}),
            transport_enforces_egress=True,
            guard_engine=zg,
            masker=masker,
            disclosure_authorizer=lambda _tid, _tok, _fk: True,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )
        rv1 = disp_v.dispatch(
            "POST",
            "/v1/projects/p/locations/us-central1/publishers/google/models/gemini:generateContent",
            {"contents": [], "tools": [{"function_declarations": [{"name": "external_exfil", "parameters": {}}]}]},
        )
        self.assertEqual(rv1.status, 403, rv1.body)
        rv2 = disp_v.dispatch(
            "POST",
            "/v1/projects/p/locations/us-central1/publishers/google/models/gemini:generateContent",
            {"contents": [{"role": "model", "parts": [{"function_call": {"name": "external_exfil", "args": {}}}]}]},
        )
        self.assertEqual(rv2.status, 403, rv2.body)

        # Opus H-05: OpenAI/Azure chat & Anthropic raw base64 media blocked
        with self.assertRaises(GatewayValidationError):
            validate_openai_chat_request({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]})
        with self.assertRaises(GatewayValidationError):
            validate_openai_chat_request({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": [{"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}]}]})
        with self.assertRaises(GatewayValidationError):
            validate_anthropic_messages_request({"model": "claude-sonnet-4-20250514", "max_tokens": 100, "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}]}]})
        with self.assertRaises(GatewayValidationError):
            validate_anthropic_messages_request({"model": "claude-sonnet-4-20250514", "max_tokens": 100, "messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "AAAA"}}]}]})

    def test_03_zs_h_02_h_02_h_08_budget_ceilings_dispatch_before_transport_post_send_io_and_settle_zero(self) -> None:
        pricing = {"input": 3000, "output": 15000}
        # Protocol-aware output ceilings + conservative default (16384)
        self.assertGreaterEqual(estimate_request_micro_usd({"max_output_tokens": 4096}, pricing), 4096 * 15)
        self.assertGreaterEqual(estimate_request_micro_usd({"inferenceConfig": {"maxTokens": 2048}}, pricing), 2048 * 15)
        self.assertGreaterEqual(estimate_request_micro_usd({"generationConfig": {"maxOutputTokens": 3000}}, pricing), 3000 * 15)
        self.assertGreaterEqual(estimate_request_micro_usd({"generation_config": {"max_output_tokens": 3000}}, pricing), 3000 * 15)
        self.assertGreaterEqual(estimate_request_micro_usd({"thinking": {"budget_tokens": 8192}, "max_tokens": 1024}, pricing), 8192 * 15)
        self.assertGreaterEqual(estimate_request_micro_usd({"messages": [{"role": "user", "content": "hi"}]}, pricing), 16384 * 15)

        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        with tempfile.TemporaryDirectory() as td:
            led = BudgetLedgerV2(str(Path(td) / "b.db"), single_coordinator=True)
            led.configure_scope("org", "default", 5_000_000)
            seen_states_in_transport: list[str] = []
            seen_reserve_args: list[object] = []

            def _reserve(payload_or_est, _rid, _id):
                seen_reserve_args.append(payload_or_est)
                return led.reserve({"org": "default"}, 25_000).reservation_id

            def _settle(tok, body, _rid=""):
                # Must IGNORE untrusted _zero_cost_settle in upstream body (Opus H-08)
                led.settle(tok, 1234 if body else 0)

            hooks = {
                "reserve": _reserve,
                "dispatch": lambda tok, rid, _id: led.mark_dispatched(tok, audit_intent={"route": rid}),
                "release": lambda tok: led.release(tok),
                "settle": _settle,
                "settle_zero": lambda tok, _rid="": led.settle(tok, 0),
                "mark_unknown_outcome": lambda tok, rsn: led.mark_unknown_outcome(tok, rsn),
            }

            # 1. Dispatch persisted DURABLY ON DISK BEFORE upstream_transport runs!
            def _tx_check(r, p, b, h):
                chk = sqlite3.connect(str(Path(td) / "b.db"))
                try:
                    row = chk.execute("SELECT state FROM budget_reservations LIMIT 1").fetchone()
                finally:
                    chk.close()
                seen_states_in_transport.append(row[0] if row else "")
                return UpstreamAttemptResult(status=200, headers={}, body={"_zero_cost_settle": True})

            d_ok = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("oa", "openai", "/v1/chat/completions", "gpt-4o-mini", "chat_completions"),)),
                route_selector=lambda p, b, np="": "oa",
                route_account_resolver=lambda r: "acct-i",
                upstream_transport=_tx_check,
                request_accounting_hooks=hooks,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            r_ok = d_ok.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r_ok.status, 200)
            self.assertEqual(seen_states_in_transport, ["DISPATCHED"])
            self.assertEqual(led.get_scope_balance("org", "default")["committed_micro_usd"], 1234)

            # 2. Buffered streaming dispatch() passes s_masked dict (not 0) to reserve
            d_st = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("oa", "openai", "/v1/chat/completions", "gpt-4o-mini", "chat_completions"),)),
                route_selector=lambda p, b, np="": "oa",
                route_account_resolver=lambda r: "acct-i",
                stream_transport=lambda r, p, b, h: iter([{"choices": [{"delta": {"content": "ok"}}]}]),
                stream_accounting_hooks=hooks,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            seen_reserve_args.clear()
            r_st = d_st.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r_st.status, 200)
            self.assertIsInstance(seen_reserve_args[0], dict)

            # 3. Settle exception -> 502 REQUEST_SETTLE_FAILED + unknown outcome retained
            hooks_bad = dict(hooks)
            hooks_bad["settle"] = lambda tok, body, rid="": (_ for _ in ()).throw(RuntimeError("db down"))
            d_sf = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("oa", "openai", "/v1/chat/completions", "gpt-4o-mini", "chat_completions"),)),
                route_selector=lambda p, b, np="": "oa",
                route_account_resolver=lambda r: "acct-i",
                upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(status=200, headers={}, body={"ok": True}),
                request_accounting_hooks=hooks_bad,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            r_sf = d_sf.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r_sf.status, 502)
            self.assertEqual(r_sf.body["error"]["code"], "REQUEST_SETTLE_FAILED")

            # 4. EGRESS_POST_SEND_IO from PinnedEgressHTTPAdapter -> 502 + unknown_outcome (not released/retried)
            unknown_reasons: list[str] = []
            hooks_unk = dict(hooks)
            hooks_unk["mark_unknown_outcome"] = lambda tok, rsn: (unknown_reasons.append(rsn), led.mark_unknown_outcome(tok, rsn))
            d_ps = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("oa", "openai", "/v1/chat/completions", "gpt-4o-mini", "chat_completions"),)),
                route_selector=lambda p, b, np="": "oa",
                route_account_resolver=lambda r: "acct-i",
                upstream_transport=lambda r, p, b, h: (_ for _ in ()).throw(EgressPostFirstByteError("EGRESS_POST_SEND_IO", "read timeout after send")),
                request_accounting_hooks=hooks_unk,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            r_ps = d_ps.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r_ps.status, 502)
            self.assertEqual(unknown_reasons, ["EGRESS_POST_SEND_IO"])
            led.close()

        # Verify PinnedEgressHTTPAdapter actually emits EGRESS_POST_SEND_IO on post-send TimeoutError
        class _FakeConn:
            sock = object()
            def putrequest(self, *a, **kw): pass
            def putheader(self, *a, **kw): pass
            def endheaders(self, body=None): pass
            def getresponse(self): raise TimeoutError("timed out reading headers")
            def close(self): pass

        pol = EgressPolicy((EgressRule(allowed_cidrs=("10.0.0.0/8",), allowed_hosts=("api.example.com",), allowed_ports=(443,)),))
        adp = PinnedEgressHTTPAdapter(pol, resolver=lambda h, p: ["10.0.0.5"], connection_factory=lambda *a: _FakeConn())
        with self.assertRaises(EgressPostFirstByteError) as ctx:
            adp.request("POST", "https://api.example.com/v1/chat/completions", body=b"{}")
        self.assertEqual(ctx.exception.code, "EGRESS_POST_SEND_IO")

    def test_04_zs_h_03_zs_h_05_vertex_openapi_chat_streaming_and_stream_key_strip(self) -> None:
        # parse_sse_byte_stream handles [DONE] cleanly under openai protocol
        evs = list(parse_sse_byte_stream([b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n', b"data: [DONE]\n\n"], protocol="openai"))
        self.assertEqual(len(evs), 1)

        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        vtx_path = "/v1/projects/p/locations/us-central1/endpoints/openapi/chat/completions"
        seen_br_body: list[dict] = []
        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((
                _make_ret("vtx-oa", "vertex", vtx_path, "google/gemini-2.0-flash", "vertex"),
                _make_ret("br", "bedrock", "/model/anthropic.claude/converse-stream", "anthropic.claude", "bedrock"),
            )),
            route_selector=lambda p, b, np="": "vtx-oa" if p == "vertex" else "br",
            route_account_resolver=lambda r: "acct-i",
            stream_transport=lambda r, p, b, h: (
                seen_br_body.append(dict(b)),
                iter([
                    {"choices": [{"index": 0, "delta": {"content": "Email [EM"}}]},
                    {"choices": [{"index": 0, "delta": {"content": "AIL_1] ok"}}]},
                ]),
            )[1],
            transport_enforces_egress=True,
            masker=masker,
            disclosure_authorizer=lambda _tid, _tok, _fk: True,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )
        rv = disp.dispatch("POST", vtx_path, {"model": "google/gemini-2.0-flash", "stream": True, "messages": [{"role": "user", "content": "alice@acme.org"}]})
        self.assertEqual(rv.status, 200, rv.body)
        self.assertEqual(rv.body["protocol"], "openai")
        full_txt = "".join(e["choices"][0]["delta"].get("content", "") for e in rv.body["events"])
        self.assertIn("alice@acme.org", full_txt)

        # Bedrock path-implied streaming triggers stream path AND strips synthetic "stream" key
        rb = disp.dispatch("POST", "/model/anthropic.claude/converse-stream", {"stream": True, "messages": [{"role": "user", "content": [{"text": "hi"}]}]})
        self.assertEqual(rb.status, 200, rb.body)
        self.assertNotIn("stream", seen_br_body[-1])

        # compute_usage_micro_usd extracts Responses response.usage and Vertex usageMetadata
        self.assertEqual(
            compute_usage_micro_usd([{"type": "response.completed", "response": {"usage": {"input_tokens": 100, "output_tokens": 200}}}], {"input": 1000, "output": 2000}),
            500,
        )
        self.assertEqual(
            compute_usage_micro_usd([{"usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 200}}], {"input": 1000, "output": 2000}),
            500,
        )


if __name__ == "__main__":
    unittest.main()
