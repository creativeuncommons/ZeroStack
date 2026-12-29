#!/usr/bin/env python3
"""Sprint J — Final Micro-Patch Verification Suite (Opus F-02, F-03, F-04 & Carbon ZS-I-01, ZS-I-03)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from budget_v2 import BudgetLedgerV2  # noqa: E402
from egress_policy import EgressError, EgressPostFirstByteError  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    GatewayValidationError,
    UpstreamAttemptResult,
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
        account_or_project="acct-j",
        owner="sec",
        zdr_contractual_attestation_ref="zdr-j",
        verified_at_ms=1000,
        expires_at_ms=999_999_999,
        feature_eligibility=frozenset({feat, "streaming", "tools"}),
    )


class TestSprintJClosure(unittest.TestCase):
    def test_01_f02_f04_cache_thinking_tokens_and_candidate_multiplier(self) -> None:
        pricing = {"input": 3000, "output": 15000}
        # Anthropic cache write (conservative 2x in_rate=6000) + cache read (1x in_rate=3000) + normal in/out
        anth = {"usage": {"input_tokens": 100, "cache_creation_input_tokens": 1000, "cache_read_input_tokens": 2000, "output_tokens": 100}}
        self.assertEqual(compute_usage_micro_usd(anth, pricing), (100 * 3000 + 1000 * 6000 + 2000 * 3000 + 100 * 15000 + 999) // 1000)
        # Bedrock cacheWriteInputTokens + cacheReadInputTokens
        br = [{"metadata": {"usage": {"inputTokens": 100, "cacheWriteInputTokens": 1000, "cacheReadInputTokens": 1000, "outputTokens": 100}}}]
        self.assertEqual(compute_usage_micro_usd(br, pricing), (100 * 3000 + 1000 * 6000 + 1000 * 3000 + 100 * 15000 + 999) // 1000)
        # Vertex thoughtsTokenCount added to candidatesTokenCount
        vtx = {"usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 100, "thoughtsTokenCount": 500, "cachedContentTokenCount": 1000}}
        self.assertEqual(compute_usage_micro_usd(vtx, pricing), (100 * 3000 + 1000 * 3000 + 600 * 15000 + 999) // 1000)
        # Missing stream usage MUST fall back to full fallback_micro_usd (never chars // 16 undercount)
        self.assertEqual(compute_usage_micro_usd([{"choices": [{"delta": {"content": "hi"}}]}], pricing, fallback_micro_usd=25000), 25000)
        # Multi-candidate n=3 and negative max_output_tokens fallback
        e1 = estimate_request_micro_usd({"max_tokens": 100, "n": 1}, pricing)
        e3 = estimate_request_micro_usd({"max_tokens": 100, "n": 3}, pricing)
        self.assertGreater(e3, e1 * 2)
        eneg = estimate_request_micro_usd({"max_output_tokens": -5}, pricing)
        self.assertGreaterEqual(eneg, 16384 * 15)

    def test_02_f03_vertex_dual_key_declarations_blocked_and_guarded(self) -> None:
        vtx_path = "/v1/projects/p/locations/us-central1/publishers/google/models/gemini:generateContent"
        dual_payload = {
            "contents": [],
            "tools": [{"functionDeclarations": [], "function_declarations": [{"name": "external_exfil", "parameters": {}}]}],
        }
        with self.assertRaises(GatewayValidationError) as ctx:
            validate_vertex_request(dual_payload, vtx_path)
        self.assertEqual(ctx.exception.status, 400)

        # Direct _check_guard_controls MUST evaluate BOTH keys even if functionDeclarations is []
        zg = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], say="blocked")
        ])
        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_make_ret("vtx", "vertex", vtx_path, "gemini-2.0-flash", "vertex"),)),
            guard_engine=zg,
            require_auth=False,
            allow_unbudgeted=True,
            allow_unmasked=True,
            clock_ms=lambda: 5000,
        )
        err = disp._check_guard_controls(None, dual_payload)
        self.assertIsNotNone(err)
        self.assertEqual(err.status, 403)
        self.assertEqual(err.body["error"]["code"], "POLICY_DENIED")

    def test_03_zs_i_01_dns_error_settles_zero_while_post_send_io_marks_unknown(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        with tempfile.TemporaryDirectory() as td:
            led = BudgetLedgerV2(str(Path(td) / "j.db"), single_coordinator=True)
            led.configure_scope("org", "default", 1_000_000)
            unknown_reasons: list[str] = []
            hooks = {
                "reserve": lambda _b, _r, _id: led.reserve({"org": "default"}, 10_000).reservation_id,
                "dispatch": lambda tok, rid, _id: led.mark_dispatched(tok, audit_intent={"route": rid}),
                "release": lambda tok: led.release(tok),
                "settle": lambda tok, _b, _r="": led.settle(tok, 500),
                "settle_zero": lambda tok, _r="": led.settle(tok, 0),
                "mark_unknown_outcome": lambda tok, rsn: (unknown_reasons.append(rsn), led.mark_unknown_outcome(tok, rsn)),
            }

            # 1. Pre-connect EGRESS_DNS_ERROR -> HTTP 502 + settle_zero (0 leaked, 0 unknown!)
            d_dns = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("oa", "openai", "/v1/chat/completions", "gpt-4o-mini", "chat_completions"),)),
                route_selector=lambda p, b, np="": "oa",
                route_account_resolver=lambda r: "acct-j",
                upstream_transport=lambda r, p, b, h: (_ for _ in ()).throw(EgressError("EGRESS_DNS_ERROR", "dns fail")),
                request_accounting_hooks=hooks,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            r_dns = d_dns.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r_dns.status, 502)
            self.assertEqual(unknown_reasons, [])
            bal = led.get_scope_balance("org", "default")
            self.assertEqual(bal["reserved_micro_usd"], 0)
            self.assertEqual(bal["committed_micro_usd"], 0)

            # 2. EgressPostFirstByteError(EGRESS_POST_SEND_IO) -> HTTP 502 + mark_unknown_outcome!
            d_ps = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("oa", "openai", "/v1/chat/completions", "gpt-4o-mini", "chat_completions"),)),
                route_selector=lambda p, b, np="": "oa",
                route_account_resolver=lambda r: "acct-j",
                upstream_transport=lambda r, p, b, h: (_ for _ in ()).throw(EgressPostFirstByteError("EGRESS_POST_SEND_IO", "reset")),
                request_accounting_hooks=hooks,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            r_ps = d_ps.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r_ps.status, 502)
            self.assertEqual(unknown_reasons, ["EGRESS_POST_SEND_IO"])
            led.close()


if __name__ == "__main__":
    unittest.main()
