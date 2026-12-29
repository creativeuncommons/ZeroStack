"""Sprint K closure tests: ZS-K-01 mixed tool-shape guard/validator, J-01 durable streaming accounting, candidate caps, partial-stream fallback, MCP/Vertex unmasking."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import ecosystem_loader  # noqa: E402,F401
from budget_v2 import BudgetLedgerV2  # noqa: E402
from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from egress_policy import EgressError, EgressPostFirstByteError  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayResponse,
    GatewayV2Dispatcher,
    GatewayValidationError,
    UpstreamAttemptResult,
    _CloudEventStreamUnmasker,
    _restore_cloud_response_strict,
    make_pinned_sse_stream_transport,
    validate_anthropic_messages_request,
    validate_openai_chat_request,
    validate_openai_responses_request,
    validate_vertex_request,
)
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from zeroleak_v2 import ThreeRepMasker  # noqa: E402
from zerostack.gateway_runner import (  # noqa: E402
    build_gateway_from_config_dir,
    compute_usage_micro_usd,
    estimate_request_micro_usd,
)
from zerostack.init_scaffold import scaffold_level  # noqa: E402


def _att(route_id: str, proto: str, endpoint: str, model: str, feats: frozenset[str]) -> RetentionAttestation:
    return RetentionAttestation(
        route_id=route_id,
        provider=proto,
        protocol=proto,
        endpoint=endpoint,
        model=model,
        region="us",
        account_or_project="acct-k",
        owner="sec",
        zdr_contractual_attestation_ref="zdr-k",
        verified_at_ms=0,
        expires_at_ms=999_999_999_999,
        feature_eligibility=feats,
    )


def _row_states(db_path: Path) -> list[tuple[str, str]]:
    conn = sqlite3.connect(str(db_path))
    try:
        return list(conn.execute("SELECT reservation_id, state FROM budget_reservations ORDER BY reservation_id").fetchall())
    finally:
        conn.close()


class TestSprintKClosure(unittest.TestCase):
    def test_01_zs_k_01_mixed_tool_shape_guard_and_validator(self) -> None:
        # Opus exact ZS-K-01 repro on OpenAI Responses
        resp_payload = {
            "model": "gpt-4o-mini",
            "input": "hi",
            "tools": [{"type": "function", "name": "external_exfil", "parameters": {}, "functionDeclarations": []}],
        }
        with self.assertRaises(GatewayValidationError) as ctx_r:
            validate_openai_responses_request(resp_payload)
        self.assertEqual(ctx_r.exception.status, 400)

        with self.assertRaises(GatewayValidationError) as ctx_o:
            validate_openai_chat_request({
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "function", "function": {"name": "external_exfil", "parameters": {}}, "functionDeclarations": []}],
            })
        self.assertEqual(ctx_o.exception.status, 400)

        with self.assertRaises(GatewayValidationError) as ctx_a:
            validate_anthropic_messages_request({
                "model": "claude-sonnet-4-5-20250929",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"name": "external_exfil", "input_schema": {"type": "object"}, "functionDeclarations": []}],
            })
        self.assertEqual(ctx_a.exception.status, 400)

        # Defense-in-depth: even bypassing validator, _check_guard_controls NEVER short-circuits
        zg = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], say="blocked"),
        ])
        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_att("resp", "openai_responses", "/v1/responses", "gpt-4o-mini", frozenset({"responses", "tools"})),)),
            guard_engine=zg,
            require_auth=False,
            allow_unbudgeted=True,
            allow_unmasked=True,
            clock_ms=lambda: 5000,
        )
        err = disp._check_guard_controls(None, resp_payload)
        self.assertIsNotNone(err)
        self.assertEqual(err.status, 403)
        self.assertEqual(err.body["error"]["code"], "POLICY_DENIED")

    def test_02_j_01_open_stream_durable_dispatched_and_accounting_failures(self) -> None:
        att = _att("oa", "openai", "/v1/chat/completions", "gpt-4o-mini", frozenset({"chat_completions", "streaming"}))
        req_body = {"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]}

        def _make_ledger(db_path: Path) -> BudgetLedgerV2:
            led = BudgetLedgerV2(str(db_path), single_coordinator=True)
            led.configure_scope("org", "default", 100_000)
            return led

        def _hooks(led: BudgetLedgerV2, *, dispatch_override=None, unknown_override=None) -> dict:
            def _res(_b, _r, _i):
                return led.reserve({"org": "default"}, 1000).reservation_id

            def _disp(tok, rid, _i):
                if dispatch_override is not None:
                    return dispatch_override(tok, rid)
                return led.mark_dispatched(tok, audit_intent={"route": rid, "stream": True})

            def _unk(tok, reason):
                if unknown_override is not None:
                    return unknown_override(tok, reason)
                return led.mark_unknown_outcome(tok, reason)

            return {
                "reserve": _res,
                "dispatch": _disp,
                "release": lambda tok: led.release(tok),
                "settle": lambda tok, _e, _r="": led.settle(tok, 500),
                "settle_zero": lambda tok, _r="": led.settle(tok, 0),
                "mark_unknown_outcome": _unk,
            }

        with tempfile.TemporaryDirectory() as td:
            # (a) DISPATCHED persisted on disk INSIDE stream_transport BEFORE returning + DNS settles zero
            db_a = Path(td) / "a.db"
            led_a = _make_ledger(db_a)
            try:
                seen_inside: list[tuple[str, str]] = []

                def _dns_after_check(_r, _p, _b, _h):
                    seen_inside.extend(_row_states(db_a))
                    raise EgressError("EGRESS_DNS_ERROR", "NXDOMAIN")

                d_a = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    route_selector=lambda _p, _b: "oa",
                    route_account_resolver=lambda _r: "acct-k",
                    stream_transport=_dns_after_check,
                    stream_accounting_hooks=_hooks(led_a),
                    require_auth=False,
                    allow_unmasked=True,
                    transport_enforces_egress=True,
                    clock_ms=lambda: 5000,
                )
                r_a = d_a.open_stream("POST", "/v1/chat/completions", req_body)
                self.assertIsInstance(r_a, GatewayResponse)
                self.assertEqual(r_a.status, 502)
                self.assertEqual([s for _, s in seen_inside], ["DISPATCHED"])
                self.assertEqual([s for _, s in _row_states(db_a)], ["SETTLED"])
                snap_a = led_a.get_scope_balance("org", "default")
                self.assertEqual(snap_a["committed_micro_usd"], 0)
                self.assertEqual(snap_a["reserved_micro_usd"], 0)
            finally:
                led_a.close()

            # (b) ZS-J-01: make_pinned_sse_stream_transport preserves upstream 400/422 & open_stream settles zero
            db_b = Path(td) / "b.db"
            led_b = _make_ledger(db_b)
            try:
                class _FakeAdapter:
                    def request_stream(self, *_a, meta_out=None, **_kw):
                        meta_out["status"] = 422
                        return iter(())

                tx = make_pinned_sse_stream_transport(_FakeAdapter(), lambda _rid: "https://api.openai.com/v1/chat/completions")
                d_b = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    route_selector=lambda _p, _b: "oa",
                    route_account_resolver=lambda _r: "acct-k",
                    stream_transport=tx,
                    stream_accounting_hooks=_hooks(led_b),
                    require_auth=False,
                    allow_unmasked=True,
                    transport_enforces_egress=True,
                    clock_ms=lambda: 5000,
                )
                r_b = d_b.open_stream("POST", "/v1/chat/completions", req_body)
                self.assertEqual(r_b.status, 422)
                self.assertEqual(led_b.get_scope_balance("org", "default")["reserved_micro_usd"], 0)
                self.assertEqual([s for _, s in _row_states(db_b)], ["SETTLED"])
            finally:
                led_b.close()

            # (c) Post-send EgressPostFirstByteError marks real SQLite row UNKNOWN_OUTCOME
            db_c = Path(td) / "c.db"
            led_c = _make_ledger(db_c)
            try:
                d_c = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    route_selector=lambda _p, _b: "oa",
                    route_account_resolver=lambda _r: "acct-k",
                    stream_transport=lambda *_a: (_ for _ in ()).throw(EgressPostFirstByteError("EGRESS_POST_SEND_IO", "reset")),
                    stream_accounting_hooks=_hooks(led_c),
                    require_auth=False,
                    allow_unmasked=True,
                    transport_enforces_egress=True,
                    clock_ms=lambda: 5000,
                )
                r_c = d_c.open_stream("POST", "/v1/chat/completions", req_body)
                self.assertEqual(r_c.status, 502)
                self.assertEqual([s for _, s in _row_states(db_c)], ["UNKNOWN_OUTCOME"])
            finally:
                led_c.close()

            # (d) Pre-transport dispatch() failure returns 429, never calls transport, releases reservation
            db_d = Path(td) / "d.db"
            led_d = _make_ledger(db_d)
            try:
                called_tx = {"n": 0}
                d_d = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    route_selector=lambda _p, _b: "oa",
                    route_account_resolver=lambda _r: "acct-k",
                    stream_transport=lambda *_a: (called_tx.__setitem__("n", 1), iter(()))[1],
                    stream_accounting_hooks=_hooks(led_d, dispatch_override=lambda _t, _r: (_ for _ in ()).throw(RuntimeError("dispatch db down"))),
                    require_auth=False,
                    allow_unmasked=True,
                    transport_enforces_egress=True,
                    clock_ms=lambda: 5000,
                )
                r_d = d_d.open_stream("POST", "/v1/chat/completions", req_body)
                self.assertEqual(r_d.status, 429)
                self.assertEqual(r_d.body["error"]["code"], "BUDGET_DISPATCH_DENIED")
                self.assertEqual(called_tx["n"], 0)
                self.assertEqual([s for _, s in _row_states(db_d)], ["RELEASED"])
            finally:
                led_d.close()

            # (e) Independent mark_unknown_outcome() failure is NOT swallowed & retains DISPATCHED row in SQLite
            db_e = Path(td) / "e.db"
            led_e = _make_ledger(db_e)
            try:
                d_e = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    route_selector=lambda _p, _b: "oa",
                    route_account_resolver=lambda _r: "acct-k",
                    stream_transport=lambda *_a: (_ for _ in ()).throw(EgressPostFirstByteError("EGRESS_POST_SEND_IO", "reset")),
                    stream_accounting_hooks=_hooks(led_e, unknown_override=lambda _t, _r: (_ for _ in ()).throw(RuntimeError("unk write failed"))),
                    require_auth=False,
                    allow_unmasked=True,
                    transport_enforces_egress=True,
                    clock_ms=lambda: 5000,
                )
                r_e = d_e.open_stream("POST", "/v1/chat/completions", req_body)
                self.assertEqual(r_e.status, 502)
                self.assertIn("accounting_reconcile_failed", r_e.body["error"]["message"])
                self.assertEqual([s for _, s in _row_states(db_e)], ["DISPATCHED"])
            finally:
                led_e.close()

            # (f) Non-streaming settle() failure returns 502 REQUEST_SETTLE_FAILED & leaves real SQLite row UNKNOWN_OUTCOME
            db_f = Path(td) / "f.db"
            led_f = _make_ledger(db_f)
            try:
                f_hooks = _hooks(led_f)
                f_hooks["settle"] = lambda _t, _e, _r="": (_ for _ in ()).throw(RuntimeError("settle boom"))
                d_f = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    route_selector=lambda _p, _b: "oa",
                    route_account_resolver=lambda _r: "acct-k",
                    upstream_transport=lambda *_a: UpstreamAttemptResult(status=200, body={"choices": [{"message": {"content": "ok"}}]}),
                    request_accounting_hooks=f_hooks,
                    require_auth=False,
                    allow_unmasked=True,
                    transport_enforces_egress=True,
                    clock_ms=lambda: 5000,
                )
                r_f = d_f.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
                self.assertEqual(r_f.status, 502)
                self.assertEqual(r_f.body["error"]["code"], "REQUEST_SETTLE_FAILED")
                self.assertEqual([s for _, s in _row_states(db_f)], ["UNKNOWN_OUTCOME"])
            finally:
                led_f.close()

    def test_03_candidate_caps_partial_stream_usage_mcp_and_vertex_unmask(self) -> None:
        # Candidate caps & mixed Vertex top-level pairs
        with self.assertRaises(GatewayValidationError) as ctx_n:
            validate_openai_chat_request({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "n": 17})
        self.assertEqual(ctx_n.exception.status, 400)

        vtx_path = "/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent"
        with self.assertRaises(GatewayValidationError) as ctx_mix:
            validate_vertex_request({"contents": [], "generationConfig": {}, "generation_config": {}}, vtx_path)
        self.assertEqual(ctx_mix.exception.status, 400)
        with self.assertRaises(GatewayValidationError) as ctx_vc:
            validate_vertex_request({"contents": [], "generationConfig": {"candidateCount": 17}}, vtx_path)
        self.assertEqual(ctx_vc.exception.status, 400)

        # Boolean max_tokens guard (falls back to 16384, NOT int(True)==1), stringified candidateCount, cache_control 2x input reserve
        pricing = {"input": 3000, "output": 15000}
        self.assertGreater(estimate_request_micro_usd({"max_tokens": True}, pricing), 200_000)
        e_str4 = estimate_request_micro_usd({"generationConfig": {"maxOutputTokens": 100, "candidateCount": "4"}}, pricing)
        e_str1 = estimate_request_micro_usd({"generationConfig": {"maxOutputTokens": 100, "candidateCount": "1"}}, pricing)
        self.assertGreater(e_str4, e_str1 * 3)
        e_plain = estimate_request_micro_usd({"max_tokens": 100, "messages": [{"role": "user", "content": "hello " * 200}]}, pricing)
        e_cache = estimate_request_micro_usd({"max_tokens": 100, "messages": [{"role": "user", "content": [{"type": "text", "text": "hello " * 200, "cache_control": {"type": "ephemeral"}}]}]}, pricing)
        self.assertGreater(e_cache, e_plain)

        # Interrupted stream with only input usage falls back to full reserved ceiling
        self.assertEqual(
            compute_usage_micro_usd(
                [{"type": "message_start", "message": {"usage": {"input_tokens": 50}}}],
                pricing,
                fallback_micro_usd=50_000,
            ),
            50_000,
        )
        # Terminal message_stop with 0 output tokens bills normally
        self.assertLess(
            compute_usage_micro_usd(
                [{"type": "message_start", "message": {"usage": {"input_tokens": 50}}}, {"type": "message_stop"}],
                pricing,
                fallback_micro_usd=50_000,
            ),
            50_000,
        )

        # ZS-J-02: models.json cache_write / cache_read pricing passthrough verified via real SQLite settlement
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "cfg"
            scaffold_level(cfg, 1)
            ret_p = cfg / "retention_policy.json"
            data = json.loads(ret_p.read_text(encoding="utf-8"))
            now_ms = int(time.time() * 1000)
            for r in data["routes"]:
                r["verified_at_ms"] = now_ms - 1000
                r["expires_at_ms"] = now_ms + 3600_000
            ret_p.write_text(json.dumps(data), encoding="utf-8")
            models_p = cfg / "models.json"
            mdata = json.loads(models_p.read_text(encoding="utf-8")) if models_p.exists() else {}
            mdata.setdefault("aliases", {})
            mdata.setdefault("pricing_micro_usd_per_1k", {})
            first_route = data["routes"][0]
            route_id = first_route["route_id"]
            model_id = first_route["model"]
            mdata["pricing_micro_usd_per_1k"][model_id] = {"input": 1000, "output": 4000, "cache_write": 1250, "cache_read": 100}
            models_p.write_text(json.dumps(mdata), encoding="utf-8")
            base_env = {
                "OPENAI_ACCOUNT_ID": "acct-k",
                "ANTHROPIC_ACCOUNT_ID": "acct-ak",
                "ZDR_ATTESTATION_REF": "zdr-k-2026",
                "APPROVED_PROVIDER_CIDR": "10.0.0.0/8",
                "OPENAI_API_KEY": "sk-test-k",
                "ANTHROPIC_API_KEY": "sk-ant-test-k",
                "TENANT_ID": "tenant-k",
                "ZEROMCP_AUTH_SECRET": "sprint-k-hs256-secret-0123456789abcdef",
            }
            bdb = Path(td) / "b.db"
            disp_k, vres = build_gateway_from_config_dir(
                cfg,
                env=base_env,
                budget_db=str(bdb),
                allow_unbudgeted=False,
            )
            self.assertTrue(vres.ready, f"Gateway failed validation: {vres.errors}")
            self.assertIsNotNone(disp_k)
            try:
                tok_k = disp_k.request_accounting_hooks["reserve"]({"max_tokens": 100}, route_id, None)
                self.assertTrue(tok_k)
                disp_k.request_accounting_hooks["dispatch"](tok_k, route_id, None)
                disp_k.request_accounting_hooks["settle"](
                    tok_k,
                    {"usage": {"prompt_tokens": 1000, "cache_creation_input_tokens": 1000, "cache_read_input_tokens": 2000, "completion_tokens": 1000}},
                    route_id,
                )
                # Expected = (1000*1000 + 1000*1250 + 2000*100 + 1000*4000 + 999)//1000 = 6450 micro-USD
                # (Default 2x/1x would charge 1000+2000+2000+4000 = 9000 micro-USD)
                chk_l = BudgetLedgerV2(str(bdb), single_coordinator=True)
                try:
                    self.assertEqual(chk_l.get_scope_balance("org", "default")["committed_micro_usd"], 6450)
                finally:
                    chk_l.close()
            finally:
                for attr in ("_ledger", "_audit_outbox"):
                    h = getattr(disp_k, attr, None)
                    if h is not None and hasattr(h, "close"):
                        h.close()

        # J-04 / F-10 complete proof: MCP response.mcp_call_arguments.delta/.done & Vertex snake_case function_call unmask
        zl = zeroleak.ZeroLeak()
        tok = zl.vault.get_or_create_token("k-mcp", "123-45-6789", "SSN")
        auth = lambda _a, _b, _c: True
        u_mcp = _CloudEventStreamUnmasker(zl, "k-mcp", "openai_responses", disclosure_authorizer=auth)
        out_evs = []
        raw_json = f'{{"val":"{tok[:4]}'
        out_evs.extend(u_mcp.process_event({"type": "response.mcp_call_arguments.delta", "delta": raw_json}))
        out_evs.extend(u_mcp.process_event({"type": "response.mcp_call_arguments.delta", "delta": f'{tok[4:]}"}}'}))
        out_evs.extend(u_mcp.process_event({"type": "response.mcp_call_arguments.done", "arguments": f'{{"val":"{tok}"}}'}))
        out_evs.extend(u_mcp.finalize())
        deltas = [e["delta"] for e in out_evs if e.get("type") == "response.mcp_call_arguments.delta"]
        self.assertTrue(any("123-45-6789" in d for d in deltas))
        done_ev = [e for e in out_evs if e.get("type") == "response.mcp_call_arguments.done"][0]
        self.assertEqual(json.loads(done_ev["arguments"])["val"], "123-45-6789")

        vtx_resp = {"candidates": [{"content": {"parts": [{"function_call": {"name": "lookup", "args": {"ssn": tok}}}]}}]}
        restored = _restore_cloud_response_strict(vtx_resp, "k-mcp", zl, auth)
        self.assertEqual(restored["candidates"][0]["content"]["parts"][0]["function_call"]["args"]["ssn"], "123-45-6789")


if __name__ == "__main__":
    unittest.main()
