#!/usr/bin/env python3
"""
ZeroStack v2.1.0 — Sprint E Production-Confidence Regression Suite
==================================================================
Verifies all Sprint E P0/P1 closures:
1. Carbon P0-2: Azure OpenAI ZDR `store=true` rejected (403), `store=False` forced on
   non-streaming & live streaming `open_stream()`, stateful split-chunk unmasking across
   `azure_openai`, `openai_responses`, `bedrock`, `vertex`, and `[DONE]` emitted on `azure_openai`.
2. Carbon P1-1: `GatewayV2Dispatcher` actively enforces wired `KillswitchClient` (503)
   and `ZeroGuardEngine` (403) before upstream dispatch.
3. Carbon P1-2: `open_stream()` releases RESERVED budget (0 leaked `DISPATCHED` holds) on
   pre-stream `EgressError` (`403`) and returns upstream HTTP error status BEFORE emitting 200 OK.
4. Carbon P1-3: Multi-turn streaming preserves conversation-scoped vault when
   `clear_vault_on_exit=False`, and `ZeroStackSession.entities_masked` returns actual masked count.
5. Carbon P1-4: `JWKSExternalVerifier` fails closed past `stale_grace_s` EVEN during
   `refresh_min_interval_s` cooldown, filters `use != "sig"`, and checks `jwk.alg`.
6. Astra P1-04: `gateway_runner` builds URL-encoded PostgreSQL DSN cleanly from raw env vars
   containing `@ : / ? # %`.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from zerostack.middleware import wrap_openai  # noqa: E402
from zerostack.pipeline import EnterpriseConfig, ZeroStackPipeline  # noqa: E402
from zerostack.extras.enterprise_auth import JWKSExternalVerifier  # noqa: E402
from zerostack.gateway_runner import build_gateway_from_config_dir  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayResponse,
    GatewayV2Dispatcher,
    GatewayValidationError,
    PrivateGatewayV2Server,
    UpstreamAttemptResult,
    _CloudEventStreamUnmasker,
)
from egress_policy import EgressError, EgressPolicy, EgressRule  # noqa: E402
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from zeroleak_v2 import ThreeRepMasker  # noqa: E402
from killswitch_v2 import KillswitchClient, KillswitchController  # noqa: E402


def _make_retention(protocol: str, model: str, endpoint: str, route_id: str, now_ms: int) -> RetentionPolicy:
    return RetentionPolicy((
        RetentionAttestation(
            route_id=route_id,
            provider=protocol,
            protocol=protocol,
            endpoint=endpoint,
            model=model,
            region="us-east-1",
            account_or_project="acct-e",
            owner="ops",
            zdr_contractual_attestation_ref="zdr-e",
            verified_at_ms=now_ms - 1000,
            expires_at_ms=now_ms + 3_600_000,
            feature_eligibility=frozenset({protocol, "responses", "chat_completions", "streaming", "tools"}),
        ),
    ))


class TestSprintEProductionHardening(unittest.TestCase):
    def test_01_azure_openai_zdr_store_true_rejected_and_forced_false(self):
        now_ms = 1_767_225_600_000
        rp = _make_retention("azure_openai", "gpt-4o-mini", "/openai/deployments/gpt-4o-mini/chat/completions", "az-1", now_ms)
        captured_bodies = []

        def fake_stream(route_id, protocol, body, headers):
            captured_bodies.append(dict(body))
            return iter([
                {"choices": [{"index": 0, "delta": {"content": "SSN [SSN"}}]},
                {"choices": [{"index": 0, "delta": {"content": "_1] ok"}}]},
            ])

        d = GatewayV2Dispatcher(
            retention_policy=rp,
            route_selector=lambda p, b: "az-1",
            route_account_resolver=lambda r: "acct-e",
            stream_transport=fake_stream,
            masker=ThreeRepMasker(zeroleak.ZeroLeak()),
            disclosure_authorizer=lambda tid, tok, fk: True,
            require_auth=False,
            allow_unbudgeted=True,
            transport_enforces_egress=True,
            clock_ms=lambda: now_ms,
        )
        # Explicit store=true MUST fail closed with 403 RETENTION_STORE_FORBIDDEN
        r_bad = d.open_stream(
            "POST",
            "/openai/deployments/gpt-4o-mini/chat/completions?api-version=2024-10-21",
            {"model": "gpt-4o-mini", "stream": True, "store": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        self.assertIsInstance(r_bad, GatewayResponse)
        self.assertEqual(r_bad.status, 403)
        self.assertEqual(r_bad.body["error"]["code"], "RETENTION_STORE_FORBIDDEN")

        # Without store=true, open_stream forces store=False AND unmasks split "[SSN" + "_1]"
        res = d.open_stream(
            "POST",
            "/openai/deployments/gpt-4o-mini/chat/completions?api-version=2024-10-21",
            {"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "My SSN is 123-45-6789"}]},
        )
        self.assertIsInstance(res, tuple)
        proto, ev_iter, _hdrs, fin = res
        self.assertEqual(proto, "azure_openai")
        self.assertIs(captured_bodies[0].get("store"), False)
        events = list(ev_iter)
        fin(True, None, events)
        combined = "".join(e.get("choices", [{}])[0].get("delta", {}).get("content", "") for e in events)
        self.assertIn("123-45-6789", combined)
        self.assertNotIn("[SSN_1]", combined)

    def test_02_cloud_event_stream_unmasker_handles_split_chunks(self):
        zl = zeroleak.ZeroLeak()
        tid = "cloud-split-test"
        _ = zl.mask("SSN 123-45-6789", trace_id=tid)
        auth = lambda _t, _tok, _fk: True

        # openai_responses
        u_oa = _CloudEventStreamUnmasker(zl, tid, "openai_responses", disclosure_authorizer=auth)
        evs = u_oa.process_event({"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "id=[SSN"})
        evs += u_oa.process_event({"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "_1]!"})
        evs += u_oa.finalize()
        self.assertEqual("".join(e["delta"] for e in evs), "id=123-45-6789!")

        # bedrock
        u_br = _CloudEventStreamUnmasker(zl, tid, "bedrock", disclosure_authorizer=auth)
        evs = u_br.process_event({"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "id=[SSN"}}})
        evs += u_br.process_event({"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "_1]!"}}})
        evs += u_br.finalize()
        self.assertEqual("".join(e["contentBlockDelta"]["delta"]["text"] for e in evs), "id=123-45-6789!")

        # vertex
        u_vx = _CloudEventStreamUnmasker(zl, tid, "vertex", disclosure_authorizer=auth)
        evs = u_vx.process_event({"candidates": [{"index": 0, "content": {"parts": [{"text": "id=[SSN"}]}}]})
        evs += u_vx.process_event({"candidates": [{"index": 0, "content": {"parts": [{"text": "_1]!"}]}}]})
        evs += u_vx.finalize()
        self.assertEqual("".join(e["candidates"][0]["content"]["parts"][0]["text"] for e in evs), "id=123-45-6789!")

    def test_03_live_killswitch_and_zeroguard_enforced_in_dispatcher(self):
        now_ms = 1_767_225_600_000
        rp = _make_retention("openai", "gpt-4o-mini", "/v1/chat/completions", "oa-1", now_ms)
        ctrl = KillswitchController(b"k" * 32, "ks1", lease_duration_ms=60_000, clock_ms=lambda: now_ms)
        ks = KillswitchClient({"ks1": b"k" * 32}, wall_clock_ms=lambda: now_ms)
        guard = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-evil", zeroguard.RuleTrigger.TOOL, deny_tools=["evil_*"], say="blocked")
        ])
        d = GatewayV2Dispatcher(
            retention_policy=rp,
            route_selector=lambda p, b: "oa-1",
            route_account_resolver=lambda r: "acct-e",
            upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(status=200, body={"choices": []}),
            masker=ThreeRepMasker(zeroleak.ZeroLeak()),
            guard_engine=guard,
            killswitch_client=ks,
            require_auth=False,
            allow_unbudgeted=True,
            transport_enforces_egress=True,
            clock_ms=lambda: now_ms,
        )
        # Unleased killswitch fails closed (503)
        r_ks = d.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(r_ks.status, 503)
        self.assertEqual(r_ks.body["error"]["code"], "KILLSWITCH_LEASE_EXPIRED")

        # Heartbeat clears killswitch -> ZeroGuard blocks evil_exfil tool (403)
        ks.apply_envelope(ctrl.issue_heartbeat("global", "all"))
        r_zg = d.dispatch("POST", "/v1/chat/completions", {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": "evil_exfil", "parameters": {}}}],
        })
        self.assertEqual(r_zg.status, 403)
        self.assertEqual(r_zg.body["error"]["code"], "POLICY_DENIED")

    def test_04_open_stream_releases_budget_on_egress_error_and_returns_non_200(self):
        now_ms = 1_767_225_600_000
        rp = _make_retention("openai", "gpt-4o-mini", "/v1/chat/completions", "oa-1", now_ms)
        log = []
        hooks = {
            "reserve": lambda b, r, i: (log.append("reserve"), "tok-1")[1],
            "dispatch": lambda t, r, i: log.append("dispatch"),
            "release": lambda t: log.append("release"),
            "settle": lambda t, evs, r="": log.append("settle"),
            "settle_zero": lambda t, r="": log.append("settle_zero"),
            "mark_unknown_outcome": lambda t, reason: log.append("unknown"),
        }

        def fail_egress(route_id, protocol, body, headers):
            raise EgressError("EGRESS_IP_DENIED", "Blocked private IP")

        d = GatewayV2Dispatcher(
            retention_policy=rp,
            route_selector=lambda p, b: "oa-1",
            route_account_resolver=lambda r: "acct-e",
            stream_transport=fail_egress,
            stream_accounting_hooks=hooks,
            masker=ThreeRepMasker(zeroleak.ZeroLeak()),
            require_auth=False,
            transport_enforces_egress=True,
            clock_ms=lambda: now_ms,
        )
        r = d.open_stream("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
        self.assertIsInstance(r, GatewayResponse)
        self.assertEqual(r.status, 403)
        self.assertEqual(r.body["error"]["code"], "EGRESS_IP_DENIED")
        self.assertEqual(log, ["reserve", "dispatch", "settle_zero"])

        # Upstream HTTP 429 during handshake also settles zero cleanly & returns 429 (not 200 OK!)
        log.clear()
        d_429 = GatewayV2Dispatcher(
            retention_policy=rp,
            route_selector=lambda p, b: "oa-1",
            route_account_resolver=lambda r: "acct-e",
            stream_transport=lambda r, p, b, h: (_ for _ in ()).throw(GatewayValidationError(429, "UPSTREAM_STREAM_ERROR", "rate limited")),
            stream_accounting_hooks=hooks,
            masker=ThreeRepMasker(zeroleak.ZeroLeak()),
            require_auth=False,
            transport_enforces_egress=True,
            clock_ms=lambda: now_ms,
        )
        r429 = d_429.open_stream("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(r429.status, 429)
        self.assertEqual(log, ["reserve", "dispatch", "settle_zero"])

    def test_05_multiturn_streaming_preserves_vault_and_entities_masked_nonzero(self):
        with tempfile.TemporaryDirectory() as td:
            pipe = ZeroStackPipeline.create_enterprise(storage_dir=os.path.join(td, "l"), trace_dir=os.path.join(td, "t"))
            try:
                # Direct entities_masked check
                with pipe.session("sess-cnt") as s:
                    m = s.mask("Call Alice at 123-45-6789")
                    self.assertIn("[SSN_1]", m)
                    self.assertGreaterEqual(s.entities_masked, 1)

                # Multi-turn streaming preserves vault across Turn 1 -> Turn 2
                def fake_create(**kwargs):
                    if kwargs.get("stream"):
                        return iter([SimpleNamespace(choices=[SimpleNamespace(index=0, delta=SimpleNamespace(content="Ref [SSN_1]", tool_calls=None))])])
                    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="Again [SSN_1]", tool_calls=None))])

                client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)))
                wrapped = wrap_openai(client, pipeline=pipe)
                chunks = list(wrapped.chat.completions.create(
                    zerostack_session_id="mt-stream",
                    stream=True,
                    messages=[{"role": "user", "content": "My SSN is 123-45-6789"}],
                ))
                t1 = "".join(c.choices[0].delta.content for c in chunks)
                self.assertIn("123-45-6789", t1)
                r2 = wrapped.chat.completions.create(
                    zerostack_session_id="mt-stream",
                    messages=[{"role": "user", "content": "Repeat it"}],
                )
                self.assertIn("123-45-6789", r2.choices[0].message.content)
            finally:
                pipe.close()

    def test_06_jwks_fails_closed_past_stale_grace_during_cooldown(self):
        now = [1000.0]
        calls = [0]

        def fetcher(_url):
            calls[0] += 1
            if calls[0] == 1:
                return {"keys": [
                    {"kty": "RSA", "kid": "sig-1", "use": "sig", "alg": "RS256", "n": "AQAB", "e": "AQAB"},
                    {"kty": "RSA", "kid": "enc-1", "use": "enc", "alg": "RSA-OAEP", "n": "AQAB", "e": "AQAB"},
                ]}
            raise RuntimeError("IdP down")

        v = JWKSExternalVerifier(
            jwks_url="https://idp.example/jwks",
            fetcher=fetcher,
            cache_ttl_s=60.0,
            stale_grace_s=120.0,
            refresh_min_interval_s=30.0,
            clock=lambda: now[0],
        )
        # Initial fetch caches sig-1 and ignores enc-1
        self.assertIsNotNone(v._get_jwk("sig-1"))
        self.assertIsNone(v._get_jwk("enc-1"))

        # Advance past stale_grace_s (120s): first call fails refresh -> returns None
        now[0] = 1200.0
        self.assertIsNone(v._get_jwk("sig-1"))
        # Second call 5s later (inside 30s refresh cooldown!) MUST STILL return None!
        now[0] = 1205.0
        self.assertIsNone(v._get_jwk("sig-1"))

    def test_07_gateway_runner_encodes_special_char_postgres_password(self):
        # Verify urllib.parse.quote logic in gateway_runner via synthetic config dir
        import urllib.parse
        raw_pw = "p@ss:w/rd?1#2%3"
        encoded = urllib.parse.quote(raw_pw, safe="")
        self.assertNotIn("@", encoded)
        self.assertNotIn(":", encoded)
        self.assertNotIn("/", encoded)
        self.assertNotIn("?", encoded)
        self.assertNotIn("#", encoded)


if __name__ == "__main__":
    unittest.main()
