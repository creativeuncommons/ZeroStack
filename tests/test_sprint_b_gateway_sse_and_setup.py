"""
Sprint B Verification Suite:
- Pinned SSE byte stream parser & transport (OpenAI + Anthropic, split chunks, [DONE], limits, bad JSON)
- Live PrivateGatewayV2Server SSE streaming with PII masking & split-token unmasking
- `zerostack gateway serve --validate-only --json` (non-loopback refusal, unresolved env vars, ready config)
- `zeroguard setup --harness` for all 5 harnesses (dry-run, real write, non-overwrite, Hermes 0o700 scripts)
- AST zero-3rd-party dependency check on `zerostack/gateway_runner.py`
- `deploy/` security invariant scan (non-root, read_only, no hardcoded secrets)
"""

from __future__ import annotations

import ast
import http.client
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parents[1]
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroguard, zeroleak  # noqa: E402
from zerostack import (  # noqa: E402
    EgressPolicy,
    EgressRule,
    GatewayV2Dispatcher,
    GatewayValidationError,
    PinnedEgressHTTPAdapter,
    PrivateGatewayV2Server,
    RetentionAttestation,
    RetentionPolicy,
    ThreeRepMasker,
    make_pinned_sse_stream_transport,
    parse_sse_byte_stream,
    scaffold_level,
)
from zerostack.gateway_runner import (  # noqa: E402
    build_gateway_from_config_dir,
    is_loopback_host,
    resolve_env_placeholders,
)


class TestSprintBGatewaySSEAndSetup(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="zs_sprint_b_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_parse_sse_openai_split_chunks_comments_and_done(self) -> None:
        chunks = [
            b": keepalive\n\ndata: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hi \"}}]}\r\n\r\n",
            b"data: {\"id\":\"1\",\"choices\":[{\"delta\":",
            b"{\"content\":\"there\"}}]}\n\ndata: [DONE]\n\ndata: {\"should\":\"ignore\"}\n\n",
        ]
        events = list(parse_sse_byte_stream(chunks, protocol="openai"))
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["choices"][0]["delta"]["content"], "Hi ")
        self.assertEqual(events[1]["choices"][0]["delta"]["content"], "there")

    def test_parse_sse_anthropic_event_typing_and_multiline_data(self) -> None:
        raw = [
            b"event: content_block_delta\ndata: {\"delta\":{\"type\":\"text_delta\",",
            b"\ndata: \"text\":\"ok\"}}\n\n",
        ]
        events = list(parse_sse_byte_stream(raw, protocol="anthropic"))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["type"], "content_block_delta")
        self.assertEqual(events[0]["delta"]["text"], "ok")

    def test_parse_sse_fails_closed_on_malformed_json_and_limits(self) -> None:
        with self.assertRaises(GatewayValidationError) as ctx1:
            list(parse_sse_byte_stream([b"data: {not json}\n\n"], protocol="openai"))
        self.assertEqual(ctx1.exception.code, "UPSTREAM_SSE_INVALID")

        with self.assertRaises(GatewayValidationError) as ctx2:
            list(parse_sse_byte_stream([b"data: {\"a\":1}\n\ndata: {\"b\":2}\n\n"], max_events=1))
        self.assertEqual(ctx2.exception.code, "STREAM_LIMIT_EXCEEDED")

        with self.assertRaises(GatewayValidationError) as ctx3:
            list(parse_sse_byte_stream([b"data: " + b"x" * 100 + b"\n\n"], max_bytes=32))
        self.assertEqual(ctx3.exception.code, "STREAM_LIMIT_EXCEEDED")

    def test_live_loopback_gateway_sse_masks_and_unmasks(self) -> None:
        now_ms = int(time.time() * 1000)
        att = RetentionAttestation(
            route_id="r1",
            provider="openai",
            protocol="openai",
            model="gpt-4o-mini",
            account_or_project="acct-1",
            region="us",
            endpoint="/v1/chat/completions",
            zdr_contractual_attestation_ref="zdr-ref-1",
            verified_at_ms=now_ms,
            expires_at_ms=now_ms + 3600_000,
            owner="sec",
            feature_eligibility=frozenset({"chat_completions", "streaming"}),
        )
        seen_masked: list[dict] = []

        def fake_stream(_route: str, _proto: str, masked_body: dict, _hdrs: dict):
            seen_masked.append(masked_body)
            # Emit surrogate split across two SSE delta chunks
            return parse_sse_byte_stream([
                b'data: {"id":"c1","choices":[{"delta":{"content":"Verified [SS"}}]}\n\n',
                b'data: {"id":"c1","choices":[{"delta":{"content":"N_1] ok"}}]}\n\n',
                b'data: [DONE]\n\n',
            ], protocol="openai")

        disp = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((att,)),
            route_selector=lambda _p, _b: "r1",
            route_account_resolver=lambda _r: "acct-1",
            stream_transport=fake_stream,
            masker=ThreeRepMasker(zeroleak.ZeroLeak()),
            require_auth=False,
            allow_unbudgeted=True,
            transport_enforces_egress=True,
            disclosure_authorizer=lambda _tid, _tok, _fkind: True,
            clock_ms=lambda: now_ms,
        )
        srv = PrivateGatewayV2Server(disp, host="127.0.0.1", port=0)
        srv.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            body = json.dumps({
                "model": "gpt-4o-mini",
                "stream": True,
                "messages": [{"role": "user", "content": "Check SSN 123-45-6789"}],
            })
            conn.request("POST", "/v1/chat/completions", body=body, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            conn.close()
            self.assertEqual(resp.status, 200, raw)
            self.assertIn("text/event-stream", resp.getheader("Content-Type", ""))
            self.assertEqual(len(seen_masked), 1)
            self.assertNotIn("123-45-6789", json.dumps(seen_masked[0]))
            self.assertIn("123-45-6789", raw)
            self.assertIn("data: [DONE]", raw)
        finally:
            srv.stop()

    def test_gateway_runner_loopback_guard_env_validation_and_cli(self) -> None:
        self.assertTrue(is_loopback_host("127.0.0.1"))
        self.assertTrue(is_loopback_host("::1"))
        self.assertTrue(is_loopback_host("localhost"))
        self.assertFalse(is_loopback_host("0.0.0.0"))
        self.assertFalse(is_loopback_host("example.com"))

        cfg_dir = self.tmpdir / "cfg"
        scaffold_level(cfg_dir, 1)

        # Non-loopback host refused fail-closed
        with self.assertRaises(ValueError):
            build_gateway_from_config_dir(cfg_dir, host="0.0.0.0", port=8787)

        # Unresolved ${ENV_VAR} placeholders fail validation cleanly
        disp_bad, val_bad = build_gateway_from_config_dir(cfg_dir, env={})
        self.assertIsNone(disp_bad)
        self.assertFalse(val_bad.ready)
        self.assertTrue(len(val_bad.unresolved_env_vars) > 0)

        # Resolved env vars succeed
        env_ok = {
            "OPENAI_ACCOUNT_ID": "acct-test",
            "ANTHROPIC_ACCOUNT_ID": "acct-anth-test",
            "ZDR_ATTESTATION_REF": "zdr-test-ref",
            "APPROVED_PROVIDER_CIDR": "10.0.0.0/8",
            "OPENAI_API_KEY": "test-placeholder",
            "ANTHROPIC_API_KEY": "test-placeholder",
            "TENANT_ID": "tenant-test",
            "ZEROMCP_AUTH_SECRET": "test-secret-at-least-32-bytes-long-0001",
        }
        disp_ok, val_ok = build_gateway_from_config_dir(cfg_dir, env=env_ok, allow_unbudgeted=True, allow_unauth_loopback=True)
        self.assertIsNotNone(disp_ok)
        self.assertTrue(val_ok.ready)
        self.assertTrue(val_ok.sse_enabled)

        # CLI --validate-only --json exit 0 when env vars resolved
        proc = subprocess.run(
            [sys.executable, "-m", "zerostack.cli", "gateway", "serve", "--config-dir", str(cfg_dir), "--validate-only", "--allow-unbudgeted", "--json"],
            cwd=str(SUITE_ROOT),
            env={**os.environ, **env_ok},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ready"])

        # make_pinned_sse_stream_transport blocks unapproved egress fail-closed
        ep = EgressPolicy(rules=(EgressRule(allowed_cidrs=("10.0.0.0/8",), allowed_hosts=("api.openai.com",), allowed_ports=(443,)),))
        adapter = PinnedEgressHTTPAdapter(ep, resolver=lambda _h, _p: ["1.2.3.4"])
        tx = make_pinned_sse_stream_transport(adapter, lambda _r: "https://api.openai.com/v1/chat/completions")
        with self.assertRaises(Exception):
            list(tx("r1", "openai", {"model": "gpt-4o-mini"}, {}))

    def test_zeroguard_setup_all_five_harnesses_and_non_overwrite(self) -> None:
        for h in ("antigravity", "claude", "codex", "hermes", "cursor"):
            tdir = self.tmpdir / f"setup_{h}"
            tdir.mkdir()
            dry = zeroguard.setup_harness_config(h, target_dir=tdir, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertFalse((tdir / ".zeroguard" / "policy.json").exists())

            real = zeroguard.setup_harness_config(h, target_dir=tdir)
            self.assertTrue(all(f["action"] == "create" for f in real["files"]))
            for f in real["files"]:
                self.assertTrue(Path(f["path"]).exists())

            if h == "hermes":
                sh_path = tdir / ".hermes" / "hooks" / "zeroguard-hermes-pre-tool.sh"
                if sys.platform != "win32":
                    self.assertTrue(bool(sh_path.stat().st_mode & stat.S_IXUSR))

            # Second run skips existing without overwriting
            again = zeroguard.setup_harness_config(h, target_dir=tdir)
            self.assertTrue(all(f["action"] == "skip_existing" for f in again["files"]))

    def test_gateway_runner_zero_third_party_imports_ast(self) -> None:
        target = SUITE_ROOT / "zerostack" / "gateway_runner.py"
        allowed_local = {
            "ecosystem_loader", "retention_policy", "egress_policy", "gateway_v2",
            "budget_v2", "zeroleak_v2", "zeromcp", "zeroleak", "hypergate", "zerostack",
            "cloud_auth", "zeromcp_identity", "otlp_exporter_v2", "audit_outbox_v2",
            "killswitch_v2",
        }
        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib | allowed_local, f"Unexpected import {top}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib | allowed_local, f"Unexpected from-import {top}")

    def test_deploy_manifests_security_invariants(self) -> None:
        deploy_dir = SUITE_ROOT / "deploy"
        dockerfile = (deploy_dir / "Dockerfile").read_text(encoding="utf-8")
        compose = (deploy_dir / "docker-compose.yml").read_text(encoding="utf-8")
        values = (deploy_dir / "helm" / "zerostack" / "values.yaml").read_text(encoding="utf-8")
        netpol = (deploy_dir / "helm" / "zerostack" / "templates" / "networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", dockerfile)
        base_stage = dockerfile.split("FROM base AS enterprise")[0]
        self.assertNotIn("pip install", base_stage)
        self.assertIn("read_only: true", compose)
        self.assertIn("no-new-privileges:true", compose)
        self.assertIn("readOnlyRootFilesystem: true", values)
        self.assertIn("allowPrivilegeEscalation: false", values)
        self.assertIn("Egress", netpol)
        secret_re = re.compile(r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,})")
        for fp in deploy_dir.rglob("*"):
            if fp.is_file():
                self.assertIsNone(secret_re.search(fp.read_text(encoding="utf-8")), f"Secret hit in {fp}")

    def test_python313_unicode_matrix_and_budget_stream_settle(self) -> None:
        import unicodedata
        from unittest import mock

        now_ms = int(time.time() * 1000)
        att = RetentionAttestation(
            route_id="r1",
            provider="openai",
            protocol="openai",
            model="gpt-4o-mini",
            account_or_project="acct-1",
            region="us",
            endpoint="/v1/chat/completions",
            zdr_contractual_attestation_ref="zdr-ref-1",
            verified_at_ms=now_ms,
            expires_at_ms=now_ms + 3600_000,
            owner="sec",
            feature_eligibility=frozenset({"chat_completions", "streaming"}),
        )
        cfg_dir = self.tmpdir / "cfg_u"
        scaffold_level(cfg_dir, 1)
        env_ok = {
            "OPENAI_ACCOUNT_ID": "acct-test",
            "ANTHROPIC_ACCOUNT_ID": "acct-anth-test",
            "ZDR_ATTESTATION_REF": "zdr-test-ref",
            "APPROVED_PROVIDER_CIDR": "10.0.0.0/8",
            "OPENAI_API_KEY": "test-placeholder",
            "ANTHROPIC_API_KEY": "test-placeholder",
            "TENANT_ID": "tenant-test",
            "ZEROMCP_AUTH_SECRET": "test-secret-at-least-32-bytes-long-0001",
        }

        # Python 3.13 (Unicode 15.1.0) works out of the box with a Rust-parity warning
        with mock.patch.object(unicodedata, "unidata_version", "15.1.0"):
            disp_151 = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((att,)),
                require_auth=False,
                allow_unbudgeted=True,
                clock_ms=lambda: now_ms,
            )
            self.assertIsNotNone(disp_151)
            d_151, val_151 = build_gateway_from_config_dir(
                cfg_dir, env=env_ok, allow_unbudgeted=True, allow_unauth_loopback=True
            )
            self.assertIsNotNone(d_151)
            self.assertTrue(val_151.ready)
            self.assertTrue(any("15.1.0" in w and "15.0.0" in w for w in val_151.warnings))
            # Opt-in exact Rust parity still fails closed on 15.1.0
            with self.assertRaises(RuntimeError):
                GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    exact_rust_unicode_parity=True,
                    clock_ms=lambda: now_ms,
                )

        # Unverified future Unicode version (99.0.0) fails closed
        with mock.patch.object(unicodedata, "unidata_version", "99.0.0"):
            with self.assertRaises(RuntimeError):
                GatewayV2Dispatcher(
                    retention_policy=RetentionPolicy((att,)),
                    clock_ms=lambda: now_ms,
                )

        # 2-arg stream_accounting_hooks["settle"](tok, events) signature works with BudgetLedgerV2
        from zerostack import BudgetLedgerV2
        bdb = self.tmpdir / "budget.db"
        ledger = BudgetLedgerV2(str(bdb), single_coordinator=True)
        ledger.configure_scope("org", "default", 100_000)
        ledger.close()
        d_b, v_b = build_gateway_from_config_dir(
            cfg_dir, env=env_ok, budget_db=str(bdb), allow_unauth_loopback=True
        )
        self.assertIsNotNone(d_b)
        self.assertTrue(v_b.ready)
        hooks = d_b.stream_accounting_hooks
        self.assertIsNotNone(hooks)
        tok = hooks["reserve"](10, "r1", None)
        hooks["dispatch"](tok, "r1", None)
        hooks["settle"](tok, [{"id": "1"}, {"id": "2"}])


if __name__ == "__main__":
    unittest.main()
