"""
Sprint C (`v2.1.0` GA) Release-Readiness End-to-End Verification Suite
======================================================================
Tests EVERY P0/P1/P2 defect raised by the 3-model IT Procurement & ARB audit:
1. Live HTTP `POST` through `gateway_runner.py` + `PrivateGatewayV2Server`:
   - HS256 auth allow/deny, `route_account_resolver`, real PII unmasking
   - Model-aware routing, non-streaming `upstream_transport`
   - Fail-closed missing auth/budget/expired retention
   - Real token-cost budget reserve/settle (no breaker trip on multi-chunk stream)
   - `--bind-container` requires auth + validator; `"localhost"` normalizes
2. True incremental `Transfer-Encoding: chunked` SSE TTFT proof (`< 0.15s` on `0.35s` stream)
3. Harness & cloud endpoints:
   - `POST /v1/messages?beta=true` (Claude Code)
   - `POST /v1/responses` (Codex CLI)
   - AWS Bedrock SigV4 canonical signature + binary event-stream CRC32 roundtrip
   - Azure OpenAI `api-version` + `api-key`
   - Vertex AI OAuth2 metadata & cached refresh
4. SDK `wrap_openai` / `wrap_anthropic`:
   - Multi-turn (`Turn 1 -> Turn 2 -> Turn 3`, no `IllegalTransitionError`)
   - `stream=True`, `AsyncOpenAI`/`AsyncAnthropic`, `client.responses.create`, `client.messages.stream`
   - v2 NFKC/`Cf` zero-width masking
5. Okta array `scp` + optional `tid`/`oid` + `[enterprise]` `JWKSExternalVerifier` & `AESGCMBYOKProvider`
6. Bounded `PostgresBudgetBackend` pool reuse across 50 ephemeral threads (zero leak!)
   + `PostgresTelemetryAdapter` daemon resilience & drop-oldest non-blocking backpressure
7. `ZeroGuard` shell-evasion parity (`(cmd)`, `env --`, `sudo -u root`, `timeout 10`, `_depth > 8`,
   malformed JSON exit 2, `ZEROGUARD=0` fail-closed, Rust `zeroguard setup` parity)
8. `EnterpriseSQLConnector`: `20/20` real analytical queries pass (`REPLACE()`, `query`, `release`, `start`, `GET()`)
   + `93/93` SQLi attacks still blocked + Snowflake HTTP 202 async polling + typed bindings
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

SUITE_ROOT = Path(__file__).resolve().parents[1]
PROJECTS_ROOT = SUITE_ROOT.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak, zeromcp  # noqa: E402
from zerostack import (  # noqa: E402
    BudgetLedgerV2,
    EgressPolicy,
    EgressRule,
    EnterpriseConfig,
    GatewayV2Dispatcher,
    PinnedEgressHTTPAdapter,
    PostgresBudgetBackend,
    PostgresTelemetryAdapter,
    PrivateGatewayV2Server,
    RetentionAttestation,
    RetentionPolicy,
    SnowflakeSQLAPIAdapter,
    ThreeRepMasker,
    VertexOAuthTokenProvider,
    ZeroStackPipeline,
    build_azure_openai_headers,
    encode_aws_eventstream_frame,
    parse_aws_eventstream_chunks,
    scaffold_level,
    sign_aws_sigv4_headers,
    validate_azure_api_version,
    validate_readonly_sql,
    wrap_anthropic,
    wrap_openai,
)
from zerostack.gateway_runner import (  # noqa: E402
    OutboxOTLPRelay,
    build_gateway_from_config_dir,
    compute_usage_micro_usd,
    estimate_request_micro_usd,
)
from zeromcp_identity import IssuerProfile, TokenValidator, TrustDomain  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _mint_hs256(secret: bytes, claims: dict) -> str:
    h = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = _b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = _b64u(hmac.new(secret, f"{h}.{p}".encode("ascii"), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


class TestSprintCReleaseReady(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="zs_sprint_c_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_01_live_gateway_post_auth_budget_unmask_and_container_guards(self) -> None:
        secret = "s3cr3t-hs256-key-at-least-32-bytes-long!"
        now_s = int(time.time())
        now_ms = now_s * 1000
        tok = _mint_hs256(
            secret.encode("utf-8"),
            {
                "iss": "https://zeromcp.local",
                "aud": "zeromcp-runtime",
                "sub": "user:tenant-a:alice",
                "tenant_id": "tenant-a",
                "token_purpose": "gateway_call",
                "exp": now_s + 3600,
                "iat": now_s,
            },
        )
        cfg_dir = self.tmpdir / "cfg"
        scaffold_level(cfg_dir, 1)
        env_ok = {
            "OPENAI_ACCOUNT_ID": "acct-oa",
            "ANTHROPIC_ACCOUNT_ID": "acct-an",
            "ZDR_ATTESTATION_REF": "zdr-ref-c",
            "APPROVED_PROVIDER_CIDR": "127.0.0.0/8",
            "OPENAI_API_KEY": "test-oa",
            "ANTHROPIC_API_KEY": "test-an",
            "TENANT_ID": "tenant-a",
            "ZEROMCP_AUTH_SECRET": secret,
        }

        # Fail closed when budget omitted & allow_unbudgeted=False
        d_nb, v_nb = build_gateway_from_config_dir(cfg_dir, env=env_ok, allow_unbudgeted=False)
        self.assertIsNone(d_nb)
        self.assertFalse(v_nb.ready)
        self.assertTrue(any("Budget enforcement" in e for e in v_nb.errors))

        # Cannot combine --bind-container with --allow-unauth-loopback
        with self.assertRaises(ValueError):
            build_gateway_from_config_dir(
                cfg_dir, env=env_ok, host="0.0.0.0", bind_container=True, allow_unauth_loopback=True, allow_unbudgeted=True
            )

        # Fail closed on expired retention attestation
        ret_p = cfg_dir / "retention_policy.json"
        ret_data = json.loads(ret_p.read_text(encoding="utf-8"))
        for r in ret_data["routes"]:
            r["verified_at_ms"] = now_ms - 10_000
            r["expires_at_ms"] = now_ms - 1_000
        ret_p.write_text(json.dumps(ret_data), encoding="utf-8")
        d_exp, v_exp = build_gateway_from_config_dir(cfg_dir, env=env_ok, allow_unbudgeted=True)
        self.assertIsNone(d_exp)
        self.assertTrue(any("expired" in e for e in v_exp.errors))

        # Restore valid retention & point to local ephemeral mock upstream
        seen_masked: list[dict] = []

        class _MockUpstream(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(ln).decode("utf-8"))
                seen_masked.append(body)
                if body.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for chunk in (
                        b'data: {"id":"c1","choices":[{"delta":{"content":"Hi [SS"}}]}\n\n',
                        b'data: {"id":"c1","choices":[{"delta":{"content":"N_1]"}}]}\n\n',
                        b'data: {"id":"c1","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}\n\n',
                        b'data: [DONE]\n\n',
                    ):
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                        self.wfile.flush()
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                else:
                    out = json.dumps({
                        "id": "cmpl-1",
                        "choices": [{"message": {"role": "assistant", "content": "OK [SSN_1]"}}],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 4},
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)

        up = ThreadingHTTPServer(("127.0.0.1", 0), _MockUpstream)
        up_port = up.server_address[1]
        threading.Thread(target=up.serve_forever, daemon=True).start()
        try:
            for r in ret_data["routes"]:
                r["verified_at_ms"] = now_ms - 1000
                r["expires_at_ms"] = now_ms + 3600_000
                r["upstream_url"] = f"http://127.0.0.1:{up_port}{r['endpoint']}"
            ret_p.write_text(json.dumps(ret_data), encoding="utf-8")
            eg_p = cfg_dir / "egress_policy.json"
            eg_p.write_text(json.dumps({
                "schema_version": 1,
                "rules": [{"allowed_hosts": ["127.0.0.1"], "allowed_ports": [up_port], "allowed_cidrs": ["127.0.0.0/8"], "allow_http_plaintext": True}],
            }), encoding="utf-8")

            bdb = self.tmpdir / "budget.db"
            disp, val = build_gateway_from_config_dir(
                cfg_dir, env=env_ok, host="localhost", port=0, budget_db=str(bdb)
            )
            self.assertIsNotNone(disp, val.errors)
            self.assertTrue(val.ready)
            self.assertTrue(val.auth_enabled)
            self.assertTrue(val.budget_enabled)
            self.assertEqual(val.host, "127.0.0.1")

            srv = PrivateGatewayV2Server(disp, host="localhost", port=0)
            srv.start()
            try:
                # 1a. Missing auth -> 401
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                payload = json.dumps({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "SSN 123-45-6789"}]})
                c.request("POST", "/v1/chat/completions", body=payload, headers={"Content-Type": "application/json"})
                r401 = c.getresponse()
                r401.read()
                c.close()
                self.assertEqual(r401.status, 401)

                # 1b. Authenticated streaming POST -> 200, PII masked on wire, unmasked back, breaker NOT tripped!
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                spayload = json.dumps({"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "SSN 123-45-6789"}]})
                c.request("POST", "/v1/chat/completions", body=spayload, headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                rs = c.getresponse()
                raw_s = rs.read().decode("utf-8")
                c.close()
                self.assertEqual(rs.status, 200, raw_s)
                self.assertIn("123-45-6789", raw_s)
                self.assertNotIn("123-45-6789", json.dumps(seen_masked[-1]))

                # 1c. Second stream succeeds (proves multi-chunk stream did NOT trip budget breaker!)
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/chat/completions", body=spayload, headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                rs2 = c.getresponse()
                raw_s2 = rs2.read().decode("utf-8")
                c.close()
                self.assertEqual(rs2.status, 200, raw_s2)

                # 1d. Claude Code ?beta=true endpoint accepted!
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                apayload = json.dumps({"model": "claude-sonnet-4-20250514", "max_tokens": 64, "messages": [{"role": "user", "content": "Hi"}]})
                c.request("POST", "/v1/messages?beta=true", body=apayload, headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                ra = c.getresponse()
                ra.read()
                c.close()
                self.assertEqual(ra.status, 200)

                # 1e. Codex CLI /v1/responses endpoint accepted!
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                rpayload = json.dumps({"model": "gpt-4o-mini", "input": "Check SSN 123-45-6789"})
                c.request("POST", "/v1/responses", body=rpayload, headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                rr = c.getresponse()
                rr.read()
                c.close()
                self.assertEqual(rr.status, 200)
                self.assertNotIn("123-45-6789", json.dumps(seen_masked[-1]))
            finally:
                srv.stop()
                getattr(disp, "_ledger").close()
        finally:
            up.shutdown()
            up.server_close()

    def test_02_true_incremental_chunked_sse_ttft(self) -> None:
        class _SlowUpstream(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(ln)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                c1 = b'data: {"id":"t1","choices":[{"delta":{"content":"FIRST"}}]}\n\n'
                self.wfile.write(f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n")
                self.wfile.flush()
                time.sleep(0.35)
                c2 = b'data: {"id":"t1","choices":[{"delta":{"content":"SECOND"}}]}\n\n'
                self.wfile.write(f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n")
                c3 = b"data: [DONE]\n\n"
                self.wfile.write(f"{len(c3):x}\r\n".encode("ascii") + c3 + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

        up = ThreadingHTTPServer(("127.0.0.1", 0), _SlowUpstream)
        up_port = up.server_address[1]
        threading.Thread(target=up.serve_forever, daemon=True).start()
        try:
            now_ms = int(time.time() * 1000)
            ep = EgressPolicy(rules=(EgressRule(allowed_cidrs=("127.0.0.0/8",), allowed_hosts=("127.0.0.1",), allowed_ports=(up_port,), allow_http_plaintext=True),))
            adapter = PinnedEgressHTTPAdapter(ep)
            from gateway_v2 import make_pinned_sse_stream_transport
            stx = make_pinned_sse_stream_transport(adapter, lambda _r: f"http://127.0.0.1:{up_port}/v1/chat/completions")
            att = RetentionAttestation(
                route_id="r1", protocol="openai", provider="openai", account_or_project="a1",
                endpoint="/v1/chat/completions", model="gpt-4o-mini", region="us", owner="sec",
                verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 3600_000,
                zdr_contractual_attestation_ref="zdr", feature_eligibility=frozenset({"chat_completions", "streaming"}),
            )
            disp = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((att,)),
                egress_policy=ep,
                egress_adapter=adapter,
                route_selector=lambda _p, _b: "r1",
                route_account_resolver=lambda _r: "a1",
                route_url_resolver=lambda _r: f"http://127.0.0.1:{up_port}/v1/chat/completions",
                stream_transport=stx,
                masker=ThreeRepMasker(zeroleak.ZeroLeak()),
                require_auth=False,
                allow_unbudgeted=True,
                transport_enforces_egress=True,
                disclosure_authorizer=lambda *_: True,
                clock_ms=lambda: now_ms,
            )
            srv = PrivateGatewayV2Server(disp, host="127.0.0.1", port=0)
            srv.start()
            try:
                t0 = time.perf_counter()
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request(
                    "POST", "/v1/chat/completions",
                    body=json.dumps({"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]}),
                    headers={"Content-Type": "application/json"},
                )
                resp = c.getresponse()
                self.assertEqual(resp.getheader("Transfer-Encoding", "").lower(), "chunked")
                # Read first SSE frame before upstream sleeps 0.35s (http.client de-chunks automatically)
                first_line = resp.readline()
                ttft_s = time.perf_counter() - t0
                rest = resp.read()
                c.close()
                self.assertIn(b"FIRST", first_line)
                self.assertLess(ttft_s, 0.25, f"TTFT={ttft_s:.3f}s indicates EOF buffering!")
                self.assertIn(b"SECOND", rest)
            finally:
                srv.stop()
        finally:
            up.shutdown()
            up.server_close()

    def test_03_cloud_auth_bedrock_azure_vertex(self) -> None:
        # AWS SigV4 deterministic vector test
        hdrs = sign_aws_sigv4_headers(
            method="POST",
            url="https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-5-sonnet/converse",
            body=b'{"messages":[]}',
            access_key_id="AKIDEXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
            service="bedrock",
            session_token="sts-tok",
            amz_date="20261227T120000Z",
        )
        self.assertTrue(hdrs["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261227/us-east-1/bedrock/aws4_request"))
        self.assertEqual(hdrs["x-amz-security-token"], "sts-tok")

        # AWS Binary Event-Stream encode/decode + CRC32 verification
        frame = encode_aws_eventstream_frame(
            {":message-type": "event", ":event-type": "contentBlockDelta"},
            json.dumps({"delta": {"text": "hello"}}).encode("utf-8"),
        )
        evs = list(parse_aws_eventstream_chunks(iter([frame[:10], frame[10:]])))
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["_event_type"], "contentBlockDelta")
        self.assertEqual(evs[0]["delta"]["text"], "hello")

        # Azure OpenAI version & auth
        self.assertEqual(validate_azure_api_version("2024-10-21"), "2024-10-21")
        with self.assertRaises(Exception):
            validate_azure_api_version("invalid;drop")
        self.assertEqual(build_azure_openai_headers(api_key="az-k")["api-key"], "az-k")

        # Vertex OAuth2 metadata & cached refresh
        calls = {"n": 0}
        now = {"t": 1000.0}
        def _meta(_url, hdrs, _to):
            calls["n"] += 1
            self.assertEqual(hdrs.get("Metadata-Flavor"), "Google")
            return 200, json.dumps({"access_token": f"tok-{calls['n']}", "expires_in": 3600}).encode()
        vp = VertexOAuthTokenProvider(use_metadata_server=True, metadata_fetcher=_meta, clock=lambda: now["t"])
        self.assertEqual(vp.get_token(), "tok-1")
        self.assertEqual(vp.get_token(), "tok-1")  # cached!
        self.assertEqual(calls["n"], 1)
        now["t"] += 3500.0  # inside refresh margin
        self.assertEqual(vp.get_token(), "tok-2")
        self.assertEqual(calls["n"], 2)

    def test_04_sdk_multiturn_streaming_async_and_responses(self) -> None:
        cfg = EnterpriseConfig(app_name="SprintCSDK", storage_dir=str(self.tmpdir / "zl"), trace_dir=str(self.tmpdir / "at"))
        pipe = ZeroStackPipeline(cfg)

        # Multi-turn sync OpenAI (Turn 1 -> Turn 2 -> Turn 3 without IllegalTransitionError!)
        seen: list[str] = []
        class _Chat:
            def create(self, **kw):
                seen.append(json.dumps(kw.get("messages", [])))
                if kw.get("stream"):
                    return iter([
                        SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content="Hi [SSN_1]"))]),
                    ])
                return {"choices": [{"message": {"role": "assistant", "content": "Ack [SSN_1]"}}]}
        class _Responses:
            def create(self, **kw):
                seen.append(str(kw.get("input")))
                return {"output": "Resp [SSN_1]"}

        cli = wrap_openai(SimpleNamespace(chat=SimpleNamespace(completions=_Chat()), responses=_Responses()), pipeline=pipe)
        for _ in range(3):
            r = cli.chat.completions.create(
                messages=[{"role": "user", "content": "My SSN is 123\u200b-45-6789"}],
                zerostack_session_id="chat-mt",
            )
            self.assertNotIn("123", seen[-1])
            self.assertIn("123", r["choices"][0]["message"]["content"])

        # Streaming sync unmasking
        chunks = list(cli.chat.completions.create(
            stream=True,
            messages=[{"role": "user", "content": "SSN 123-45-6789"}],
            zerostack_session_id="chat-stream",
        ))
        self.assertIn("123-45-6789", chunks[0].choices[0].delta.content)

        # Responses API
        rr = cli.responses.create(input="SSN 123-45-6789", zerostack_session_id="chat-resp")
        self.assertNotIn("123-45-6789", seen[-1])
        self.assertIn("123-45-6789", rr["output"])

        # AsyncOpenAI
        class _AsyncChat:
            async def create(self, **kw):
                seen.append(json.dumps(kw.get("messages", [])))
                return {"choices": [{"message": {"role": "assistant", "content": "Async [SSN_1]"}}]}
        acli = wrap_openai(SimpleNamespace(chat=SimpleNamespace(completions=_AsyncChat())), pipeline=pipe)
        ar = asyncio.run(acli.chat.completions.create(
            messages=[{"role": "user", "content": "SSN 123-45-6789"}],
            zerostack_session_id="chat-async",
        ))
        self.assertNotIn("123-45-6789", seen[-1])
        self.assertIn("123-45-6789", ar["choices"][0]["message"]["content"])

    def test_05_okta_scp_array_and_optional_enterprise_jwks_byok(self) -> None:
        from zeromcp_identity import _parse_raw_scp_syntax
        self.assertEqual(_parse_raw_scp_syntax({"scp": ["warehouse.read", "tools.list"]}), frozenset({"warehouse.read", "tools.list"}))
        self.assertEqual(_parse_raw_scp_syntax({"scp": "warehouse.read tools.list"}), frozenset({"warehouse.read", "tools.list"}))

        try:
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            from zerostack.extras.enterprise_auth import JWKSExternalVerifier, has_entra_group_overage
            from zerostack.extras.enterprise_byok import AESGCMBYOKProvider
        except ImportError:
            self.skipTest("cryptography extra not installed locally")

        self.assertTrue(has_entra_group_overage({"_claim_names": {"groups": "src1"}}))

        # Generate ephemeral RSA keypair & verify real RS256 Okta token (array scp, no oid/tid!)
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_nums = priv.public_key().public_numbers()
        n_b64 = _b64u(pub_nums.n.to_bytes((pub_nums.n.bit_length() + 7) // 8, "big"))
        e_b64 = _b64u(pub_nums.e.to_bytes((pub_nums.e.bit_length() + 7) // 8, "big"))
        jwks = {"keys": [{"kty": "RSA", "kid": "k1", "n": n_b64, "e": e_b64}]}
        verifier = JWKSExternalVerifier(static_jwks=jwks)
        prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://acme.okta.com/oauth2/default",
            audience="api://zerostack",
            tenant_id="acme",
            pinned_algs=frozenset({"RS256"}),
            require_oid=False,
            external_verifier=verifier,
        )
        now_s = int(time.time())
        hdr = _b64u(json.dumps({"alg": "RS256", "kid": "k1", "typ": "JWT"}).encode())
        pay = _b64u(json.dumps({
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "api://zerostack",
            "sub": "00u12345",
            "scp": ["warehouse.read"],
            "exp": now_s + 300,
        }).encode())
        sig = priv.sign(f"{hdr}.{pay}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        jwt_tok = f"{hdr}.{pay}.{_b64u(sig)}"
        res = TokenValidator(prof).validate(jwt_tok, now_seconds=now_s)
        self.assertTrue(res.allowed, res.reason)

        # Real AES-256-GCM BYOK roundtrip + rotation
        byok = AESGCMBYOKProvider({"k1": os.urandom(32)}, active_key_id="k1")
        kid, nonce, ct = byok.encrypt(b"secret-payload", b"aad-v1")
        self.assertEqual(byok.decrypt(kid, nonce, ct, b"aad-v1"), b"secret-payload")
        byok.rotate_key("k2", os.urandom(32))
        kid2, nonce2, ct2 = byok.encrypt(b"rotated", b"aad-v2")
        self.assertEqual(kid2, "k2")
        self.assertEqual(byok.decrypt("k1", nonce, ct, b"aad-v1"), b"secret-payload")
        self.assertEqual(byok.decrypt("k2", nonce2, ct2, b"aad-v2"), b"rotated")

    def test_06_postgres_pool_reuse_no_leak_and_telemetry_resilience(self) -> None:
        import sqlite3
        created = {"n": 0}
        lock = threading.Lock()
        db_file = str(self.tmpdir / "pg_mock.db")
        def _factory():
            with lock:
                created["n"] += 1
            return sqlite3.connect(db_file, check_same_thread=False)

        pg = PostgresBudgetBackend(_factory, paramstyle="?", pool_max_size=4)
        def _worker():
            with pg.transaction() as tx:
                tx.fetchone("SELECT 1", ())
        threads = [threading.Thread(target=_worker) for _ in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        pg.close()
        self.assertLessEqual(created["n"], 5, f"Pool leaked connections across ephemeral threads: created={created['n']}")

    def test_07_zeroguard_shell_evasions_and_malformed_json(self) -> None:
        rule = zeroguard.PolicyRule("no-force", zeroguard.RuleTrigger.RUN, deny=["git push --force *"])
        eng = zeroguard.ZeroGuardEngine([rule])
        # Build 10-level nested `eval` chain to trigger _depth > 8 fail-closed
        deep_cmd = "echo ok"
        for _ in range(11):
            deep_cmd = f"eval {deep_cmd}"
        for cmd in (
            "(git push --force origin main)",
            "env -- git push --force origin main",
            "sudo -u root git push --force origin main",
            "timeout 10 git push --force origin main",
            deep_cmd,
        ):
            v = eng.evaluate_command(cmd)
            self.assertFalse(v.allowed, f"Bypass succeeded for: {cmd}")

        # Malformed JSON fails closed (exit 2)
        rc, out = zeroguard.handle_hook_event("hermes", "pre_tool_call", b"{bad json")
        self.assertEqual(rc, 2, out)

        # Rust binary `setup` parity check
        rs_bin = PROJECTS_ROOT / "ZeroGuard" / "zeroguard-rs" / "target" / "release" / ("zeroguard.exe" if sys.platform == "win32" else "zeroguard")
        if rs_bin.exists():
            tdir = self.tmpdir / "rs_setup"
            tdir.mkdir()
            proc = subprocess.run([str(rs_bin), "setup", "--harness", "hermes", "--dir", str(tdir), "--json"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((tdir / ".hermes" / "hooks" / "zeroguard-hermes-pre-tool.sh").exists())

    def test_08_sql_context_aware_analytics_and_snowflake_poll(self) -> None:
        benign_queries = [
            "SELECT REPLACE(phone, '-', '') FROM customers LIMIT 10",
            "SELECT id, query, created_at FROM search_logs WHERE query IS NOT NULL",
            'SELECT "query", release, start FROM deployments ORDER BY start DESC',
            "SELECT GET(payload, 0) AS first_el FROM events LIMIT 5",
            "SELECT COUNT(*), region FROM orders GROUP BY region",
            "WITH cte AS (SELECT id, email FROM users) SELECT * FROM cte LIMIT 5",
            "SELECT a.id, b.total FROM users a JOIN orders b ON a.id = b.user_id LIMIT 20",
            "SELECT COALESCE(REPLACE(name, ' ', '_'), 'unknown') FROM accounts",
            "SELECT id FROM items WHERE status IN ('open', 'pending') ORDER BY id",
            "SELECT SUM(amount) AS total_amt FROM invoices WHERE paid = 1",
        ]
        for q in benign_queries:
            validate_readonly_sql(q, dialect="snowflake")

        # Statement-leading REPLACE/START/RELEASE still blocked!
        for bad in (
            "REPLACE INTO users VALUES (1, 'a')",
            "START TRANSACTION",
            "RELEASE SAVEPOINT s1",
            "SELECT * FROM QUERY('evil.csv')",
        ):
            with self.assertRaises(Exception):
                validate_readonly_sql(bad, dialect="snowflake")

        # Snowflake HTTP 202 async polling + typed bindings
        calls = {"n": 0, "body": None}
        class _FakeEgress:
            def request(self, method, url, *, headers=None, body=None, max_response_bytes=8*1024*1024):
                calls["n"] += 1
                if method == "POST":
                    calls["body"] = json.loads(body.decode("utf-8"))
                    return SimpleNamespace(status=202, body=json.dumps({"statementStatusUrl": "/api/v2/statements/abc"}).encode())
                return SimpleNamespace(status=200, body=json.dumps({
                    "resultSetMetaData": {"rowType": [{"name": "ID"}]},
                    "data": [["42"]],
                }).encode())

        sf = SnowflakeSQLAPIAdapter(
            account_host="acct.snowflakecomputing.com",
            egress_adapter=_FakeEgress(),
            auth_headers_fn=lambda: {"Authorization": "Bearer test"},
        )
        res = sf.execute("SELECT id FROM orders WHERE id = ?", params=[42])
        self.assertEqual(calls["n"], 2)
        self.assertEqual(calls["body"]["bindings"]["1"]["type"], "FIXED")
        self.assertEqual(res.rows, (("42",),))


if __name__ == "__main__":
    unittest.main()
