"""
ZeroStack Conformance Regression Tests — Middleware Multimodal/System Masking,
Durable WAL Zero-PII Guarantee, Receipt Counter Truthfulness & Docs Smoke Tests.
"""

import json
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace

TESTS_DIR = Path(__file__).resolve().parent
SUITE_ROOT = TESTS_DIR.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeromcp
from zerostack import ZeroStackPipeline, wrap_anthropic, wrap_openai
from zerostack.middleware import format_turnkey_receipt


class _OpaqueUnrecognizedPayload:
    pass


class TestZeroStackMiddlewareAndWalPrivacy(unittest.TestCase):
    def setUp(self):
        self.temp_storage = tempfile.mkdtemp()
        self.temp_trace = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_storage, ignore_errors=True)
        shutil.rmtree(self.temp_trace, ignore_errors=True)

    def test_wrap_openai_list_content_tool_calls_and_fail_closed(self):
        pipe = ZeroStackPipeline.create_enterprise(
            app_name="OpenAIMultimodalTest",
            storage_dir=self.temp_storage,
            trace_dir=self.temp_trace,
        )
        captured = {}

        def mock_create(*args, **kwargs):
            captured["messages"] = kwargs.get("messages", [])
            captured["tools"] = kwargs.get("tools", [])
            msg0 = captured["messages"][0]["content"][0]["text"]
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content=[{"type": "text", "text": f"Ack: {msg0}"}],
                            tool_calls=[
                                SimpleNamespace(
                                    function=SimpleNamespace(arguments='{"ssn": "[SSN_1]"}')
                                )
                            ],
                        )
                    )
                ]
            )

        client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=mock_create))
        )
        wrapped = wrap_openai(client, pipeline=pipe)

        tools = [
            {"function": {"name": "check_tax_id", "description": "Verify SSN tax record", "parameters": {}}},
            {"function": {"name": "k8s_restart", "description": "Restart cluster pods", "parameters": {}}},
        ]
        resp = wrapped.chat.completions.create(
            model="gpt-4o",
            messages=[
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Verify tax record for SSN 123-45-6789."},
                        {"type": "image_url", "image_url": {"url": "https://example.com/img.png"}},
                    ],
                },
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "check_tax_id", "arguments": '{"email": "alice@acme.com"}'},
                        }
                    ],
                },
            ],
            tools=tools,
            zerostack_session_id="openai_mm_sess",
            zerostack_top_k=1,
        )

        raw_wire = json.dumps(captured["messages"])
        self.assertNotIn("123-45-6789", raw_wire)
        self.assertNotIn("alice@acme.com", raw_wire)
        self.assertIn("[SSN_1]", raw_wire)
        self.assertIn("[EMAIL_1]", raw_wire)
        self.assertEqual(len(captured["tools"]), 1)
        self.assertEqual(captured["tools"][0]["function"]["name"], "check_tax_id")

        # Response list content and tool_call arguments are both unmasked cleanly
        self.assertIn("123-45-6789", resp.choices[0].message.content[0]["text"])
        self.assertIn("123-45-6789", resp.choices[0].message.tool_calls[0].function.arguments)

        # Fail closed on unrecognized content object by default
        with self.assertRaises(TypeError):
            wrapped.chat.completions.create(
                model="gpt-4o",
                messages=[{"role": "user", "content": _OpaqueUnrecognizedPayload()}],
                zerostack_session_id="openai_mm_fail_closed",
            )

        # Explicit opt-out skips unrecognized field cleanly without masking
        ok_resp = wrapped.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "user", "content": [{"type": "text", "text": "SSN 123-45-6789"}]},
                {"role": "user", "content": _OpaqueUnrecognizedPayload()},
            ],
            zerostack_session_id="openai_mm_opt_out",
            zerostack_allow_unrecognized_content=True,
        )
        self.assertIsNotNone(ok_resp)

    def test_wrap_anthropic_system_and_tool_result_blocks(self):
        pipe = ZeroStackPipeline.create_enterprise(
            app_name="AnthropicMultimodalTest",
            storage_dir=self.temp_storage,
            trace_dir=self.temp_trace,
        )
        captured = {}

        def mock_create(*args, **kwargs):
            captured["system"] = kwargs.get("system")
            captured["messages"] = kwargs.get("messages", [])
            user_txt = captured["messages"][0]["content"][0]["text"]
            return SimpleNamespace(
                content=[
                    SimpleNamespace(text=f"Processed {user_txt} under {captured['system'][0]['text']}"),
                    SimpleNamespace(
                        type="tool_use",
                        name="notify",
                        input={"email": "[EMAIL_1]"},
                    ),
                ]
            )

        client = SimpleNamespace(messages=SimpleNamespace(create=mock_create))
        wrapped = wrap_anthropic(client, pipeline=pipe)

        resp = wrapped.messages.create(
            model="claude-3-5-sonnet-20241022",
            system=[{"type": "text", "text": "Service key sk-live-99a8b7c6d5e4a1b2 authorized."}],
            messages=[
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Help alice@acme.com with SSN 123-45-6789."},
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_1",
                            "content": [{"type": "text", "text": "DB row SSN 123-45-6789"}],
                        },
                    ],
                }
            ],
            zerostack_session_id="anthropic_mm_sess",
        )

        wire_dump = json.dumps({"system": captured["system"], "messages": captured["messages"]})
        self.assertNotIn("sk-live-99a8b7c6d5e4a1b2", wire_dump)
        self.assertNotIn("123-45-6789", wire_dump)
        self.assertNotIn("alice@acme.com", wire_dump)
        self.assertIn("[SSN_1]", wire_dump)
        self.assertIn("[EMAIL_1]", wire_dump)

        # Verify response text and tool_use.input both restituted
        self.assertIn("sk-live-99a8b7c6d5e4a1b2", resp.content[0].text)
        self.assertIn("123-45-6789", resp.content[0].text)
        self.assertEqual(resp.content[1].input["email"], "alice@acme.com")

    def test_execute_mcp_tool_zero_wal_leakage_and_in_memory_restore(self):
        tool_seen = {}

        def _inspect_customer(args: dict):
            ssn = args["ssn"]
            contact = args["contact"]
            tool_seen["ssn"] = ssn
            tool_seen["contact"] = contact
            return json.dumps({"status": "verified", "echo_ssn": ssn, "echo_contact": contact})

        zeromcp.register_tool(
            "test_wal_privacy_inspect_customer",
            "Inspects customer SSN and email",
            {"type": "object", "properties": {"ssn": {"type": "string"}, "contact": {"type": "string"}}},
            _inspect_customer,
        )

        try:
            pipe = ZeroStackPipeline.create_enterprise(
                app_name="WalPrivacyTest",
                storage_dir=self.temp_storage,
                trace_dir=self.temp_trace,
            )
            with pipe.session("wal_privacy_sess_01") as sess:
                masked_prompt = sess.mask("Customer alice@acme.com has SSN 123-45-6789.")
                self.assertIn("[EMAIL_1]", masked_prompt)
                self.assertIn("[SSN_1]", masked_prompt)

                # Tool called with surrogate tokens (e.g. from LLM)
                tool_res = sess.execute_mcp_tool(
                    "test_wal_privacy_inspect_customer",
                    {"ssn": "[SSN_1]", "contact": "[EMAIL_1]"},
                )

                # 1. Local tool received authentic unmasked values strictly in RAM
                self.assertEqual(tool_seen["ssn"], "123-45-6789")
                self.assertEqual(tool_seen["contact"], "alice@acme.com")

                # 2. Returned tool output is re-masked before entering caller / model context
                res_json = json.dumps(tool_res)
                self.assertNotIn("123-45-6789", res_json)
                self.assertNotIn("alice@acme.com", res_json)
                self.assertIn("[SSN_1]", res_json)
                self.assertIn("[EMAIL_1]", res_json)

                # 3. Direct raw-PII call also masks before journaling to disk
                sess.execute_mcp_tool(
                    "test_wal_privacy_inspect_customer",
                    {"ssn": "321-65-4321", "contact": "bob@acme.com"},
                )

            # 4. Inspect all SQLite files (.db, .db-wal, .db-shm) on disk: ZERO raw secrets
            db_files = [
                Path(root) / fname
                for root, _, fnames in os.walk(self.temp_storage)
                for fname in fnames
            ]
            self.assertTrue(len(db_files) > 0)
            for fpath in db_files:
                raw_bytes = fpath.read_bytes()
                for secret in (b"123-45-6789", b"321-65-4321", b"alice@acme.com", b"bob@acme.com"):
                    self.assertNotIn(secret, raw_bytes, f"Raw PII {secret!r} leaked into {fpath}")
        finally:
            zeromcp.TOOLS.pop("test_wal_privacy_inspect_customer", None)

    def test_format_turnkey_receipt_reflects_counters(self):
        partial = format_turnkey_receipt(
            {"trace_id": "t1", "tools_presented": 2, "latency_ms": 0.4, "entities_masked": 3, "unmasked_fields_skipped": 1}
        )
        self.assertIn("Partial Coverage", partial)
        self.assertIn("1 unmasked fields skipped", partial)
        self.assertNotIn("Zero PII Exfiltrated", partial)

        unavail = format_turnkey_receipt({"trace_id": "t2", "tools_presented": 1, "latency_ms": 0.2})
        self.assertIn("Telemetry Unavailable", unavail)
        self.assertNotIn("Zero PII Exfiltrated", unavail)

        full = format_turnkey_receipt(
            {"trace_id": "t3", "tools_presented": 2, "latency_ms": 0.3, "entities_masked": 2, "unmasked_fields_skipped": 0}
        )
        self.assertIn("Zero PII Exfiltrated (2 entities masked, 0 fields skipped)", full)

    def test_quickstart_snippets_smoke(self):
        qs_text = (SUITE_ROOT / "QUICKSTART.md").read_text(encoding="utf-8")
        py_blocks = re.findall(r"```python\n(.*?)\n```", qs_text, flags=re.DOTALL)
        self.assertGreaterEqual(len(py_blocks), 2)

        # 1. Execute 15-Line Drop-in Snippet directly
        ns1 = {}
        exec(compile(py_blocks[0], "QUICKSTART_block_0", "exec"), ns1)
        self.assertIn("123-45-6789", ns1["final_output"])
        self.assertNotIn("123-45-6789", ns1["clean_prompt"])
        self.assertGreaterEqual(len(ns1["active_tools"]), 1)

        # 2. Execute LangChain snippet with stubbed langchain modules
        class _RunnableLambda:
            def __init__(self, fn):
                self.fn = fn

            def __or__(self, other):
                def _chained(x):
                    out = self.fn(x)
                    return other.invoke(out) if hasattr(other, "invoke") else other.fn(out)
                return _RunnableLambda(_chained)

            def invoke(self, x):
                return self.fn(x)

        lc_core = types.ModuleType("langchain_core")
        lc_runnables = types.ModuleType("langchain_core.runnables")
        lc_runnables.RunnableLambda = _RunnableLambda
        lc_mod = types.ModuleType("langchain")
        lc_tools = types.ModuleType("langchain.tools")
        lc_tools.tool = lambda fn: fn

        saved_mods = {k: sys.modules.get(k) for k in ("langchain_core", "langchain_core.runnables", "langchain", "langchain.tools")}
        sys.modules["langchain_core"] = lc_core
        sys.modules["langchain_core.runnables"] = lc_runnables
        sys.modules["langchain"] = lc_mod
        sys.modules["langchain.tools"] = lc_tools
        try:
            ns2 = {}
            exec(compile(py_blocks[1], "QUICKSTART_block_1", "exec"), ns2)

            seen_wire = {}
            class _FakeModel:
                def invoke(self, sanitized_text):
                    seen_wire["text"] = sanitized_text
                    return f"Model reply for {sanitized_text}"

            chain = ns2["make_zeroleak_chain"](_FakeModel(), "sess_001")
            out = chain.invoke("Transfer $50 to alice@acme.com")
            self.assertNotIn("alice@acme.com", seen_wire["text"])
            self.assertIn("[EMAIL_1]", seen_wire["text"])
            self.assertIn("alice@acme.com", out)

            # @vault.protect_tool works against the module-level vault inside trusted trace_context
            with ns2["vault"].trace_context("sess_001"):
                tool_out = ns2["execute_bank_transfer"]("[EMAIL_1]", 25.0)
            self.assertNotIn("alice@acme.com", tool_out)
            self.assertIn("[EMAIL_1]", tool_out)
        finally:
            for k, old in saved_mods.items():
                if old is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = old


if __name__ == "__main__":
    unittest.main()
