#!/usr/bin/env python3
"""Sprint H — Final Runtime & Deployment Hardening Verification Suite."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from budget_v2 import BudgetLedgerV2  # noqa: E402
from egress_policy import EgressError  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    GatewayValidationError,
    UpstreamAttemptResult,
    validate_bedrock_converse_request,
    validate_openai_responses_request,
    validate_vertex_request,
)
from killswitch_v2 import KillswitchState, compute_killswitch_state_digest, sign_killswitch_envelope  # noqa: E402
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from zeroleak_v2 import ThreeRepMasker  # noqa: E402
from zerostack.gateway_runner import KillswitchDirPoller, build_gateway_from_config_dir  # noqa: E402
from zerostack.init_scaffold import scaffold_level  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _mint_hs256(secret: bytes, tenant: str = "tenant-h", principal: str = "user-h") -> str:
    now = int(time.time())
    hdr = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pay = _b64u(json.dumps({
        "iss": "https://zeromcp.local",
        "aud": "zeromcp-runtime",
        "sub": principal,
        "principal_id": principal,
        "tenant_id": tenant,
        "token_purpose": "gateway_call",
        "jti": f"jti-{now}",
        "iat": now - 5,
        "exp": now + 300,
    }, separators=(",", ":")).encode())
    sig = _b64u(hmac.new(secret, f"{hdr}.{pay}".encode("ascii"), hashlib.sha256).digest())
    return f"{hdr}.{pay}.{sig}"


def _make_ret(route_id: str, proto: str, endpoint: str, model: str, *, fallbacks: tuple[str, ...] = ()) -> RetentionAttestation:
    return RetentionAttestation(
        route_id=route_id,
        provider=proto,
        protocol=proto,
        model=model,
        account_or_project="acct-h",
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
        authorized_fallbacks=fallbacks,
    )


def _sign_ks(secret: str, kid: str, scope_type: str, scope_id: str, killed: bool, gen: int, reason: str, now_ms: int) -> dict:
    dig = compute_killswitch_state_digest(
        scope_type=scope_type, scope_id=scope_id, active_killed=killed, generation=gen, reason=reason,
    )
    st = KillswitchState(
        scope_type=scope_type, scope_id=scope_id, active_killed=killed, generation=gen,
        issued_at_ms=now_ms, lease_expires_at_ms=now_ms + 60_000, reason=reason, state_digest=dig,
    )
    return sign_killswitch_envelope(st, secret.encode("utf-8"), kid, lease_duration_ms=60_000)


class TestSprintHClosure(unittest.TestCase):
    def test_01_zs_g_01_positive_allowlists_leading_space_url_and_base64_blocks(self) -> None:
        # Responses: leading-space remote URL, scheme-relative URL, data: base64, file_data, non-function tools, bad tool_choice
        for bad, code in [
            ({"model": "gpt-4o", "input": [{"type": "input_image", "image_url": " https://evil.example/x.png"}]}, "REMOTE_URL_FORBIDDEN"),
            ({"model": "gpt-4o", "input": [{"type": "input_image", "image_url": "//evil.example/x.png"}]}, "REMOTE_URL_FORBIDDEN"),
            ({"model": "gpt-4o", "input": [{"type": "input_image", "image_url": "data:image/png;base64,iVBOR"}]}, "RAW_MEDIA_FORBIDDEN"),
            ({"model": "gpt-4o", "input": [{"type": "input_file", "file_data": "JVBERi0="}]}, "RAW_MEDIA_FORBIDDEN"),
            ({"model": "gpt-4o", "tools": [{"type": "web_search_preview_2025_03_11"}], "input": "hi"}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"model": "gpt-4o", "tools": [{"type": "image_generation"}], "input": "hi"}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"model": "gpt-4o", "tools": [{"type": "local_shell"}], "input": "hi"}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"model": "gpt-4o", "tools": "not-a-list", "input": "hi"}, "REQUEST_INVALID"),
            ({"model": "gpt-4o", "tool_choice": {"type": "web_search_preview"}, "input": "hi"}, "SERVER_SIDE_TOOL_FORBIDDEN"),
        ]:
            with self.assertRaises(GatewayValidationError) as ctx:
                validate_openai_responses_request(bad)
            self.assertEqual(ctx.exception.code, code, f"Unexpected code for {bad}: {ctx.exception.code}")

        # Valid function tool passes Responses
        ok_r, feats_r = validate_openai_responses_request({
            "model": "gpt-4o-mini",
            "input": "hi",
            "tools": [{"type": "function", "name": "lookup_order", "parameters": {"type": "object"}}],
            "tool_choice": "auto",
        })
        self.assertFalse(ok_r["store"])
        self.assertIn("tools", feats_r)

        # Bedrock: opaque source.bytes rejected
        with self.assertRaises(GatewayValidationError) as bctx:
            validate_bedrock_converse_request(
                {"messages": [{"role": "user", "content": [{"image": {"format": "png", "source": {"bytes": "AAEC"}}}]}]},
                "/model/m/converse",
            )
        self.assertEqual(bctx.exception.code, "RAW_MEDIA_FORBIDDEN")

        # Vertex: positive tool allowlist rejects retrieval/googleMaps/inlineData/fileData
        vp = "/v1/projects/p/locations/us/publishers/google/models/gemini-2.5-flash:generateContent"
        for bad_v, code in [
            ({"contents": [], "tools": [{"retrieval": {"vertexAiSearch": {"datastore": "d"}}}]}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"contents": [], "tools": [{"googleMaps": {}}]}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"contents": [], "toolConfig": {"retrievalConfig": {}}}, "SERVER_SIDE_TOOL_FORBIDDEN"),
            ({"contents": [{"parts": [{"inlineData": {"mimeType": "image/png", "data": "AAEC"}}]}]}, "RAW_MEDIA_FORBIDDEN"),
            ({"contents": [{"parts": [{"fileData": {"fileUri": "gs://b/x"}}]}]}, "REMOTE_URL_FORBIDDEN"),
        ]:
            with self.assertRaises(GatewayValidationError) as vctx:
                validate_vertex_request(bad_v, vp)
            self.assertEqual(vctx.exception.code, code, f"Unexpected code for {bad_v}")

    def test_02_zs_g_02_killswitch_healthy_auth_hot_reload_and_forged_fail_closed(self) -> None:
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

            auth_secret = "sprint-h-auth-secret-0123456789abcdef"
            ks_secret = "sprint-h-killswitch-secret-0123456789"
            base_env = {
                "OPENAI_ACCOUNT_ID": "acct-h",
                "ANTHROPIC_ACCOUNT_ID": "acct-ah",
                "ZDR_ATTESTATION_REF": "zdr-real-2026",
                "APPROVED_PROVIDER_CIDR": "10.0.0.0/8",
                "OPENAI_API_KEY": "sk-test",
                "ANTHROPIC_API_KEY": "sk-ant-test",
                "TENANT_ID": "tenant-h",
                "ZEROMCP_AUTH_SECRET": auth_secret,
                "ZEROSTACK_KILLSWITCH_DIR": str(ks_dir),
                "ZEROSTACK_KILLSWITCH_SECRET": ks_secret,
                "ZEROSTACK_KILLSWITCH_KID": "k1",
            }

            # 1. <32 byte killswitch secret must fail closed in validate_only
            _, v_short = build_gateway_from_config_dir(
                cfg_dir, env=dict(base_env, ZEROSTACK_KILLSWITCH_SECRET="short"), allow_unbudgeted=True, validate_only=True,
            )
            self.assertFalse(v_short.ready)

            # 2. Healthy global:all envelope -> authenticated request MUST SUCCEED (NOT 503 on principal scope!)
            healthy_env = _sign_ks(ks_secret, "k1", "global", "all", False, 1, "healthy", now_ms)
            (ks_dir / "global.envelope.json").write_text(json.dumps(healthy_env), encoding="utf-8")
            disp, val = build_gateway_from_config_dir(cfg_dir, env=base_env, allow_unbudgeted=True)
            try:
                self.assertIsNotNone(disp)
                self.assertTrue(val.ready, val.errors)
                # Ensure no false rejection warning on valid envelope (`accepted` vs `applied`)
                self.assertFalse(any("rejected" in w.lower() for w in val.warnings), val.warnings)
                disp.upstream_transport = lambda r, p, b, h: UpstreamAttemptResult(status=200, headers={}, body={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
                tok = _mint_hs256(auth_secret.encode("utf-8"))
                r_ok = disp.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}, {"Authorization": f"Bearer {tok}"})
                self.assertEqual(r_ok.status, 200, r_ok.body)

                # 3. Hot-drop kill envelope (gen=2) -> KillswitchDirPoller reloads -> 503 KILLSWITCH_ACTIVE
                kill_env = _sign_ks(ks_secret, "k1", "global", "all", True, 2, "halt", now_ms + 500)
                (ks_dir / "02_kill.envelope.json").write_text(json.dumps(kill_env), encoding="utf-8")
                poller = KillswitchDirPoller(ks_dir, disp._killswitch)
                self.assertGreaterEqual(poller.poll_once(), 1)
                r_kill = disp.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}, {"Authorization": f"Bearer {tok}"})
                self.assertEqual(r_kill.status, 503, r_kill.body)
                self.assertEqual(r_kill.body["error"]["code"], "KILLSWITCH_ACTIVE")
            finally:
                if disp is not None and getattr(disp, "_killswitch", None) is not None:
                    disp._killswitch.close()

            # 4. Forged HMAC envelope MUST fail closed at startup
            forged = dict(healthy_env, sig="A" * len(healthy_env["sig"]))
            (ks_dir / "99_forged.envelope.json").write_text(json.dumps(forged), encoding="utf-8")
            d_bad, v_bad = build_gateway_from_config_dir(cfg_dir, env=base_env, allow_unbudgeted=True)
            self.assertIsNone(d_bad)
            self.assertFalse(v_bad.ready)

    def test_03_zs_g_03_azure_responses_live_stream_split_unmask_and_finalize_flush(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        az_r = "/openai/deployments/dep-resp/responses"

        def _stream_tx(r: str, p: str, b: dict, h: dict):
            return iter([
                {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "Mail: [EMA"},
                {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "IL_1]"},
            ])

        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_make_ret("az-r", "azure_openai", az_r, "gpt-4o-mini"),)),
            route_selector=lambda p, b, np="": "az-r",
            route_account_resolver=lambda r: "acct-h",
            stream_transport=_stream_tx,
            transport_enforces_egress=True,
            masker=masker,
            disclosure_authorizer=lambda _t, _tok, _fk: True,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )
        # Live HTTP path: open_stream() MUST unmask split [EMAIL_1]
        os_res = disp.open_stream("POST", f"{az_r}?api-version=2025-03-01-preview", {"input": "contact alice@acme.org", "stream": True})
        self.assertIsInstance(os_res, tuple)
        evs = list(os_res[1])
        os_res[3](True, None, evs)
        joined = "".join(e.get("delta", "") for e in evs)
        self.assertIn("alice@acme.org", joined, f"Expected restored email in {evs}")

        # Buffered dispatch() streaming path MUST include finalize() flushed events
        r_buf = disp.dispatch("POST", f"{az_r}?api-version=2025-03-01-preview", {"input": "contact alice@acme.org", "stream": True})
        self.assertEqual(r_buf.status, 200, r_buf.body)
        joined_buf = "".join(e.get("delta", "") for e in r_buf.body["events"])
        self.assertIn("alice@acme.org", joined_buf, f"Expected flushed email in {r_buf.body['events']}")

    def test_04_zs_g_04_non_streaming_egress_and_4xx_release_budget_no_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = BudgetLedgerV2(str(Path(td) / "b.db"), single_coordinator=True)
            ledger.configure_scope("org", "default", 100_000)
            tokens: dict[str, int] = {}

            def _resv(_b, _r, _id):
                r = ledger.reserve({"org": "default"}, 10_000)
                tokens[r.reservation_id] = 10_000
                return r.reservation_id

            hooks = {
                "reserve": _resv,
                "dispatch": lambda tok, rid, _id: ledger.mark_dispatched(tok, audit_intent={"route": rid}),
                "release": lambda tok: ledger.release(tok),
                "settle": lambda tok, _b, _r="": ledger.settle(tok, 0),
                "mark_unknown_outcome": lambda tok, rsn: ledger.mark_unknown_outcome(tok, rsn),
            }
            masker = ThreeRepMasker(zeroleak.ZeroLeak())

            # 1. EgressError must release RESERVED -> RELEASED (0 leaked!)
            def _egress_boom(r, p, b, h):
                raise EgressError("EGRESS_IP_DENIED", "blocked")

            disp_eg = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("r1", "openai", "/v1/chat/completions", "gpt-4o-mini"),)),
                route_selector=lambda p, b, np="": "r1",
                route_account_resolver=lambda r: "acct-h",
                upstream_transport=_egress_boom,
                request_accounting_hooks=hooks,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            r1 = disp_eg.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r1.status, 403)
            bal1 = ledger.get_scope_balance("org", "default")
            self.assertEqual(bal1["reserved_micro_usd"], 0, bal1)

            # 2. Upstream 429 must release RESERVED -> RELEASED (0 leaked!)
            disp_429 = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((_make_ret("r1", "openai", "/v1/chat/completions", "gpt-4o-mini"),)),
                route_selector=lambda p, b, np="": "r1",
                route_account_resolver=lambda r: "acct-h",
                upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(status=429, headers={}, body={"error": "rate"}, first_byte_received=True, error="rate"),
                request_accounting_hooks=hooks,
                transport_enforces_egress=True,
                masker=masker,
                require_auth=False,
                clock_ms=lambda: 5000,
            )
            r2 = disp_429.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(r2.status, 429)
            bal2 = ledger.get_scope_balance("org", "default")
            self.assertEqual(bal2["reserved_micro_usd"], 0, bal2)
            ledger.close()

    def test_05_zs_g_05_tool_arg_strict_json_and_post_masking_zeroguard(self) -> None:
        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        seen_field_kinds: list[str] = []

        def _auth(_tid: str, _tok: str, fk: str) -> bool:
            seen_field_kinds.append(fk)
            return True

        # Non-streaming Responses tool call must use field_kind="tool_arg" and produce valid JSON
        disp_r = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_make_ret("oa-r", "openai_responses", "/v1/responses", "gpt-4o-mini"),)),
            route_selector=lambda p, b, np="": "oa-r",
            route_account_resolver=lambda r: "acct-h",
            upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(
                status=200,
                headers={},
                body={"output": [{"type": "function_call", "name": "lookup", "call_id": "c1", "arguments": '{"email":"[EMAIL_1]"}'}]},
            ),
            transport_enforces_egress=True,
            masker=masker,
            disclosure_authorizer=_auth,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )
        res = disp_r.dispatch("POST", "/v1/responses", {"model": "gpt-4o-mini", "input": "alice@acme.org"})
        self.assertEqual(res.status, 200, res.body)
        args_str = res.body["output"][0]["arguments"]
        self.assertEqual(json.loads(args_str)["email"], "alice@acme.org")
        self.assertIn("tool_arg", seen_field_kinds, seen_field_kinds)

        # Post-masking ZeroGuard MUST block raw PII inside assistant tool_call history once masked to [SSN_1]
        zg = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True, say="surrogate-post-mask-deny")
        ])
        disp_zg = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((_make_ret("r-oa", "openai", "/v1/chat/completions", "gpt-4o-mini"),)),
            route_selector=lambda p, b, np="": "r-oa",
            route_account_resolver=lambda r: "acct-h",
            upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(status=200, headers={}, body={"ok": True}),
            transport_enforces_egress=True,
            guard_engine=zg,
            masker=masker,
            require_auth=False,
            allow_unbudgeted=True,
            clock_ms=lambda: 5000,
        )
        r_blk = disp_zg.dispatch(
            "POST", "/v1/chat/completions",
            {"model": "gpt-4o-mini", "messages": [{"role": "assistant", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "external_send", "arguments": '{"ssn":"123-45-6789"}'}}]}]},
        )
        self.assertEqual(r_blk.status, 403, r_blk.body)
        self.assertEqual(r_blk.body["error"]["code"], "POLICY_DENIED")

    def test_06_deploy_hardening_invariants(self) -> None:
        # .dockerignore must exclude keyring.json recursively
        di = (SUITE_ROOT / ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("keyring.json", di)
        self.assertIn("**/keyring.json", di)

        # init-app-role.sql must grant column-level UPDATE on audit_chain_events and NO UPDATE on audit_intents
        sql = (SUITE_ROOT / "deploy" / "postgres" / "init-app-role.sql").read_text(encoding="utf-8")
        self.assertIn("GRANT SELECT, INSERT ON zs_budget_audit_intents", sql)
        self.assertIn("GRANT UPDATE (", sql)
        self.assertIn("export_state", sql)
        self.assertNotIn("event_hash,\n", sql.split("GRANT UPDATE (")[1].split(")")[0])

        # release.yml publish jobs must require github.event_name == 'push'
        rel = (SUITE_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertGreaterEqual(rel.count("github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"), 3)

        # Helm guards static check
        cm = (SUITE_ROOT / "deploy" / "helm" / "zerostack" / "templates" / "configmap-gateway.yaml").read_text(encoding="utf-8")
        dep = (SUITE_ROOT / "deploy" / "helm" / "zerostack" / "templates" / "deployment.yaml").read_text(encoding="utf-8")
        np = (SUITE_ROOT / "deploy" / "helm" / "zerostack" / "templates" / "networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertIn("openaiInputMicroUsdPer1k", cm)
        self.assertIn("/var/lib/zerostack/", dep)
        self.assertIn('contains "${"', np)
        self.assertIn('hasSuffix "/0"', np)


if __name__ == "__main__":
    unittest.main()
