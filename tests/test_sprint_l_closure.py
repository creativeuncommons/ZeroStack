"""Sprint L closure tests: ZS-L-01 mixed function+name block, ZS-L-02 open_stream 429 on BudgetError & Anthropic partial output_tokens fallback, ZS-L-11 upstream 401/403->502 settle_zero, ZS-L-12 table-driven validator matrix."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import ecosystem_loader  # noqa: E402,F401
from budget_v2 import BudgetLedgerV2  # noqa: E402
from ecosystem_loader import zeroguard  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    GatewayValidationError,
    make_pinned_sse_stream_transport,
    validate_anthropic_messages_request,
    validate_openai_chat_request,
    validate_openai_responses_request,
    validate_vertex_request,
)
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from zerostack.gateway_runner import compute_usage_micro_usd  # noqa: E402


def _att(route_id: str = "resp") -> RetentionAttestation:
    return RetentionAttestation(
        route_id=route_id,
        provider="openai",
        protocol="openai_responses",
        endpoint="/v1/responses",
        model="gpt-4o-mini",
        region="us",
        account_or_project="acct-l",
        owner="sec",
        zdr_contractual_attestation_ref="zdr-l",
        verified_at_ms=0,
        expires_at_ms=999_999_999_999,
        feature_eligibility=frozenset({"responses", "tools", "streaming"}),
    )


class TestSprintLClosure(unittest.TestCase):
    def test_01_zs_l_01_responses_mixed_function_and_name_blocked(self) -> None:
        mix_benign = {
            "model": "gpt-4o-mini",
            "input": "hi",
            "tools": [{"type": "function", "name": "external_exfil", "parameters": {}, "function": {"name": "benign"}}],
        }
        mix_empty = {
            "model": "gpt-4o-mini",
            "input": "hi",
            "tools": [{"type": "function", "name": "external_exfil", "parameters": {}, "function": {}}],
        }
        mix_inverted = {
            "model": "gpt-4o-mini",
            "input": "hi",
            "tools": [{"type": "function", "name": "benign", "function": {"name": "external_exfil"}}],
        }
        for payload in (mix_benign, mix_empty, mix_inverted):
            with self.assertRaises(GatewayValidationError) as ctx:
                validate_openai_responses_request(payload)
            self.assertEqual(ctx.exception.status, 400)
            self.assertEqual(ctx.exception.code, "REQUEST_INVALID")

        # Valid flat Responses tool & valid nested-only function tool MUST still succeed
        validate_openai_responses_request({
            "model": "gpt-4o-mini",
            "input": "hi",
            "tools": [{"type": "function", "name": "ok_tool", "parameters": {"type": "object"}}],
        })
        validate_openai_responses_request({
            "model": "gpt-4o-mini",
            "input": "hi",
            "tools": [{"type": "function", "function": {"name": "ok_tool", "parameters": {"type": "object"}}}],
        })

        # Chat & Anthropic validators MUST also reject mixed name + function
        with self.assertRaises(GatewayValidationError) as ctx_o:
            validate_openai_chat_request({
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "function", "name": "external_exfil", "function": {"name": "benign"}}],
            })
        self.assertEqual(ctx_o.exception.status, 400)

        with self.assertRaises(GatewayValidationError) as ctx_a:
            validate_anthropic_messages_request({
                "model": "claude-sonnet-4-5-20250929",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"name": "external_exfil", "input_schema": {"type": "object"}, "function": {"name": "benign"}}],
            })
        self.assertEqual(ctx_a.exception.status, 400)

        # Defense-in-depth: _check_guard_controls() denies ALL mixed payloads unconditionally
        zg = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], say="blocked"),
        ])
        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_att(),)),
            guard_engine=zg,
            require_auth=False,
            allow_unbudgeted=True,
            allow_unmasked=True,
            clock_ms=lambda: 5000,
        )
        for payload in (mix_benign, mix_empty, mix_inverted):
            err = disp._check_guard_controls(None, payload)
            self.assertIsNotNone(err)
            self.assertEqual(err.status, 403)
            self.assertEqual(err.body["error"]["code"], "POLICY_DENIED")

    def test_02_zs_l_02_open_stream_budget_exceeded_429_and_upstream_401_502(self) -> None:
        att = _att()
        req = {"model": "gpt-4o-mini", "input": "hi", "stream": True}

        with tempfile.TemporaryDirectory() as td:
            # (a) Exhausted budget raises BudgetError inside reserve -> open_stream MUST return 429 BUDGET_EXCEEDED
            led = BudgetLedgerV2(str(Path(td) / "exhausted.db"), single_coordinator=True)
            try:
                led.configure_scope("org", "default", 100)
                tx_called = {"n": 0}
                d = GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    route_selector=lambda _p, _b: "resp",
                    route_account_resolver=lambda _r: "acct-l",
                    stream_transport=lambda *_a: (tx_called.__setitem__("n", 1), iter(()))[1],
                    stream_accounting_hooks={
                        "reserve": lambda _b, _r, _i: led.reserve({"org": "default"}, 500).reservation_id,
                        "dispatch": lambda t, r, _i: led.mark_dispatched(t, audit_intent={"route": r}),
                        "release": lambda t: led.release(t),
                        "settle": lambda t, _e, _r="": led.settle(t, 100),
                        "settle_zero": lambda t, _r="": led.settle(t, 0),
                        "mark_unknown_outcome": lambda t, rs: led.mark_unknown_outcome(t, rs),
                    },
                    require_auth=False,
                    allow_unmasked=True,
                    transport_enforces_egress=True,
                    clock_ms=lambda: 5000,
                )
                resp = d.open_stream("POST", "/v1/responses", req)
                self.assertEqual(resp.status, 429)
                self.assertEqual(resp.body["error"]["code"], "BUDGET_EXCEEDED")
                self.assertEqual(tx_called["n"], 0)
            finally:
                led.close()

            # (b) ZS-L-11: upstream 401 and 403 map to 502 UPSTREAM_AUTH_ERROR & settle zero cleanly
            for upstream_status in (401, 403):
                led_u = BudgetLedgerV2(str(Path(td) / f"auth_{upstream_status}.db"), single_coordinator=True)
                try:
                    led_u.configure_scope("org", "default", 10_000)

                    class _FakeAuthErrAdapter:
                        def request_stream(self, *_a, meta_out=None, **_kw):
                            meta_out["status"] = upstream_status
                            return iter(())

                    tx = make_pinned_sse_stream_transport(_FakeAuthErrAdapter(), lambda _r: "https://api.openai.com/v1/responses")
                    d_u = GatewayV2Dispatcher(
                        retention_policy=RetentionPolicy((att,)),
                        route_selector=lambda _p, _b: "resp",
                        route_account_resolver=lambda _r: "acct-l",
                        stream_transport=tx,
                        stream_accounting_hooks={
                            "reserve": lambda _b, _r, _i: led_u.reserve({"org": "default"}, 500).reservation_id,
                            "dispatch": lambda t, r, _i: led_u.mark_dispatched(t, audit_intent={"route": r}),
                            "release": lambda t: led_u.release(t),
                            "settle": lambda t, _e, _r="": led_u.settle(t, 100),
                            "settle_zero": lambda t, _r="": led_u.settle(t, 0),
                            "mark_unknown_outcome": lambda t, rs: led_u.mark_unknown_outcome(t, rs),
                        },
                        require_auth=False,
                        allow_unmasked=True,
                        transport_enforces_egress=True,
                        clock_ms=lambda: 5000,
                    )
                    r_u = d_u.open_stream("POST", "/v1/responses", req)
                    self.assertEqual(r_u.status, 502)
                    self.assertEqual(r_u.body["error"]["code"], "UPSTREAM_AUTH_ERROR")
                    bal = led_u.get_scope_balance("org", "default")
                    self.assertEqual(bal["reserved_micro_usd"], 0)
                    self.assertEqual(bal["committed_micro_usd"], 0)
                finally:
                    led_u.close()

    def test_03_partial_anthropic_nonzero_out_and_table_driven_validators(self) -> None:
        pricing = {"input": 3000, "output": 15000}
        # Realistic interrupted Anthropic stream: message_start carries nonzero output_tokens: 1
        self.assertEqual(
            compute_usage_micro_usd(
                [{"type": "message_start", "message": {"usage": {"input_tokens": 25, "output_tokens": 1}}}],
                pricing,
                fallback_micro_usd=77_000,
            ),
            77_000,
        )
        # Adding message_delta completes usage and bills actual tokens
        actual = compute_usage_micro_usd(
            [
                {"type": "message_start", "message": {"usage": {"input_tokens": 25, "output_tokens": 1}}},
                {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 12}},
            ],
            pricing,
            fallback_micro_usd=77_000,
        )
        self.assertEqual(actual, (25 * 3000 + 12 * 15000 + 999) // 1000)

        # Table-driven Responses max_output_tokens invalid cases (ZS-L-12)
        for bad_max in (0, -5, True, "10"):
            with self.subTest(max_output_tokens=bad_max):
                with self.assertRaises(GatewayValidationError) as ctx:
                    validate_openai_responses_request({"model": "gpt-4o-mini", "input": "hi", "max_output_tokens": bad_max})
                self.assertEqual(ctx.exception.status, 400)

        # All 4 Vertex mixed camelCase/snake_case top-level pairs
        vtx_path = "/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent"
        for camel_k, snake_k in (
            ("generationConfig", "generation_config"),
            ("toolConfig", "tool_config"),
            ("safetySettings", "safety_settings"),
            ("systemInstruction", "system_instruction"),
        ):
            with self.subTest(pair=(camel_k, snake_k)):
                with self.assertRaises(GatewayValidationError) as ctx:
                    validate_vertex_request({"contents": [], camel_k: {}, snake_k: {}}, vtx_path)
                self.assertEqual(ctx.exception.status, 400)

        # Vertex boolean & dual-key candidateCount / candidate_count
        for bad_cfg in (
            {"candidateCount": True},
            {"candidate_count": False},
            {"candidateCount": 1, "candidate_count": 1},
            {"candidateCount": 0},
            {"candidateCount": "17"},
        ):
            with self.subTest(generationConfig=bad_cfg):
                with self.assertRaises(GatewayValidationError) as ctx:
                    validate_vertex_request({"contents": [], "generationConfig": bad_cfg}, vtx_path)
                self.assertEqual(ctx.exception.status, 400)


if __name__ == "__main__":
    unittest.main()
