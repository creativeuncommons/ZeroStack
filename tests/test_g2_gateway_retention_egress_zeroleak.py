#!/usr/bin/env python3
"""
ZeroStack v2.0 Gate G2 Test Suite
=================================
Covers:
1. ZeroLeak 3-representation Unicode 15.0.0 NFKC + Cf provenance & literal-token escaping
2. TextDeltaUnmasker (1-byte / mid-UTF-8 / mid-placeholder) & StructuredStreamUnmasker
   (OpenAI & Anthropic index-correlated tool JSON, strict duplicate-key reject, fail-closed
   disclosure authorizer, verbatim thinking/redacted_thinking/signature/unknown blocks)
3. RetentionPolicy attestation manifest, lifecycle states, cycle & cross-protocol rejection
4. EgressPolicy & PinnedEgressHTTPAdapter (single-resolve DNS, mixed-IP abort with 0 connects,
   IPv4-mapped IPv6 unmapping, 302 redirect abort with 0 follow-up connects, env proxy ignore,
   policy_revision pool invalidation, Host/SNI preservation, real loopback HTTP roundtrip)
5. PrivateGatewayV2Server & GatewayV2Dispatcher (loopback + 0o600 UDS, unsafe bind rejections,
   endpoint/field/server-tool/beta allowlists, store=false injection, thinking passthrough,
   pre-first-byte same-protocol failover with independent budget reservations, post-first-byte
   no-failover, strict HTTP framing)
6. Shared gate_g2_conformance JSON vectors
7. Zero third-party Python runtime imports AST check
"""

from __future__ import annotations

import ast
import http.client
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

import zerostack  # noqa: E402
from ecosystem_loader import zeroleak as zeroleak_mod  # noqa: E402
import zeroleak_v2  # noqa: E402
import retention_policy  # noqa: E402
import egress_policy  # noqa: E402
import gateway_v2  # noqa: E402
from zeromcp_identity import TokenValidator  # noqa: E402

VECTORS_PATH = SUITE_ROOT / "tests" / "conformance_vectors" / "v2_core_vectors.json"


def _load_vectors() -> dict:
    with VECTORS_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _send_raw_http_tcp(host: str, port: int, raw: bytes) -> tuple[int, dict, bytes]:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(raw)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    return _parse_http_response(b"".join(chunks))


def _send_raw_http_uds(uds_path: str, raw: bytes) -> tuple[int, dict, bytes]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(uds_path)
        sock.sendall(raw)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    return _parse_http_response(b"".join(chunks))


def _parse_http_response(raw: bytes) -> tuple[int, dict, bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def _make_json_post(path: str, payload: dict, extra_headers: dict | None = None) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdrs = {
        "Host": "127.0.0.1",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        "Connection": "close",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    head = f"POST {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("utf-8") + body


class TestGateG2ZeroLeakThreeRep(unittest.TestCase):
    def test_strict_json_dependency_wired(self):
        self.assertIsNotNone(zeroleak_v2.parse_json_strict)
        self.assertIsNotNone(gateway_v2.parse_json_strict)
        self.assertEqual(zerostack.__version__, "2.1.0")
        self.assertIs(zerostack.ThreeRepMasker, zeroleak_v2.ThreeRepMasker)
        self.assertIs(zerostack.RetentionPolicy, retention_policy.RetentionPolicy)
        self.assertIs(zerostack.EgressPolicy, egress_policy.EgressPolicy)
        self.assertIs(zerostack.PrivateGatewayV2Server, gateway_v2.PrivateGatewayV2Server)

    def test_unicode_normalization_segments_vectors(self):
        vectors = _load_vectors()
        cases = vectors["unicode_normalization_segments"]
        self.assertGreaterEqual(len(cases), 8)
        for case in cases:
            cid = case["id"]
            orig = case["original"]
            smap = zeroleak_v2.build_shadow_segments(orig)
            self.assertEqual(smap.detection_shadow, case["expected_shadow"], cid)
            self.assertEqual(len(smap.shadow_to_orig_char), len(smap.detection_shadow), cid)
            self.assertEqual(len(smap.shadow_to_orig_byte), len(smap.detection_shadow), cid)
            if case.get("shadow_match_span") is not None:
                ss, se = case["shadow_match_span"]
                os_, oe_ = smap.map_shadow_span(ss, se)
                self.assertEqual([os_, oe_], case["expected_original_span"], cid)
                bs, be = smap.map_shadow_span_bytes(ss, se)
                self.assertEqual(orig.encode("utf-8")[bs:be].decode("utf-8"), orig[os_:oe_], cid)

    def test_lone_surrogate_rejected_and_redact_field_fallback(self):
        with self.assertRaises(zeroleak_v2.UnmappableProvenanceError):
            zeroleak_v2.build_shadow_segments("bad\ud800text")
        zl = zeroleak_mod.ZeroLeak(mode="enforce")
        masker = zeroleak_v2.ThreeRepMasker(zl)
        with self.assertRaises(zeroleak_v2.UnmappableProvenanceError):
            masker.mask("bad\ud800text", "trc-sur", fail_mode="reject")
        res = masker.mask("bad\ud800text", "trc-sur", fail_mode="redact_field")
        self.assertEqual(res.mapped_spans[0].entity_type, "UNMAPPABLE_FIELD")
        self.assertNotIn("\ud800", res.redacted_transport)

    def test_three_rep_mask_roundtrip_and_literal_token_escape(self):
        zl = zeroleak_mod.ZeroLeak(mode="enforce")
        masker = zeroleak_v2.ThreeRepMasker(zl)
        # Obfuscated fullwidth + ZWSP SSN plus spoofed literal token
        text = "Call SSN \uff11\uff12\uff13-\u200b45-\u200b6789 and fake [SSN_1] now."
        res = masker.mask(text, "trc-rt")
        self.assertNotIn("123-45-6789", res.redacted_transport)
        self.assertNotIn("\uff11\uff12\uff13", res.redacted_transport)
        # Spoofed literal token must be escaped so it does not collide with minted vault token
        restored = zl.unmask(res.redacted_transport, "trc-rt")
        self.assertEqual(restored, text)
        # Boundary-preserving dual scan: original \b intact even when Cf removal fuses digits (G2-R3-001)
        res_b = masker.mask("SSN 123-45-6789\u200b1", "trc-bnd")
        self.assertNotIn("123-45-6789", res_b.redacted_transport)


class TestGateG2StreamingUnmaskers(unittest.TestCase):
    def setUp(self):
        self.zl = zeroleak_mod.ZeroLeak(mode="enforce")
        self.masker = zeroleak_v2.ThreeRepMasker(self.zl)
        self.trace_id = "trc-stream"
        self.masked = self.masker.mask("Alice alice@example.org café", self.trace_id)
        # Locate minted email token
        self.email_tok = next(m.token for m in self.masked.mapped_spans if m.is_pii)

    def test_text_delta_1byte_mid_utf8_and_mid_placeholder(self):
        raw = f"Hi {self.email_tok} — café!".encode("utf-8")
        # Authorized: restores exact email
        um_ok = zeroleak_v2.TextDeltaUnmasker(
            self.zl,
            self.trace_id,
            disclosure_authorizer=lambda tid, tok, kind: tid == self.trace_id and kind == "text",
        )
        out = "".join(um_ok.feed_bytes(raw[i : i + 1]) for i in range(len(raw))) + um_ok.finish()
        self.assertEqual(out, "Hi alice@example.org — café!")

        # Fail-closed when authorizer is None or raises
        um_none = zeroleak_v2.TextDeltaUnmasker(self.zl, self.trace_id, disclosure_authorizer=None)
        out_none = "".join(um_none.feed_bytes(raw[i : i + 1]) for i in range(len(raw))) + um_none.finish()
        self.assertEqual(out_none, f"Hi {self.email_tok} — café!")

        # Holdback min length rejects undersized values that would split valid placeholders
        with self.assertRaises(ValueError):
            zeroleak_v2.TextDeltaUnmasker(self.zl, self.trace_id, max_placeholder_len=8)

        def _boom(_tid, _tok, _kind):
            raise RuntimeError("authz offline")

        um_err = zeroleak_v2.TextDeltaUnmasker(self.zl, self.trace_id, disclosure_authorizer=_boom)
        out_err = "".join(um_err.feed_bytes(raw[i : i + 1]) for i in range(len(raw))) + um_err.finish()
        self.assertEqual(out_err, f"Hi {self.email_tok} — café!")

    def test_openai_structured_stream_tool_calls_and_errors(self):
        um = zeroleak_v2.StructuredStreamUnmasker(
            self.zl,
            self.trace_id,
            "openai",
            disclosure_authorizer=lambda tid, tok, kind: kind == "tool_arg",
        )
        # Split JSON across chunks correlated by (req_id, choice_index, tool_call_index)
        e1 = um.process_event({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "delta": {
                    "content": f"Sending to {self.email_tok}",
                    "tool_calls": [{
                        "index": 0,
                        "id": "call_1",
                        "function": {"name": "send_mail", "arguments": '{"to":"' + self.email_tok[:3]},
                    }],
                },
                "finish_reason": None,
            }],
        })
        # Text token NOT restored (authorizer only permits tool_arg); partial tool_calls suppressed
        self.assertNotIn("alice@example.org", e1[0]["choices"][0]["delta"]["content"])
        self.assertNotIn("tool_calls", e1[0]["choices"][0]["delta"])

        e2 = um.process_event({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": {"arguments": self.email_tok[3:] + '","ok":true}'},
                    }],
                },
                "finish_reason": "tool_calls",
            }],
        })
        tcs = e2[0]["choices"][0]["delta"]["tool_calls"]
        self.assertEqual(len(tcs), 1)
        self.assertEqual(tcs[0]["id"], "call_1")
        self.assertEqual(json.loads(tcs[0]["function"]["arguments"]), {"to": "alice@example.org", "ok": True})
        um.finalize()

        # Conflicting id mid-stream rejected
        um_conf = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai")
        um_conf.process_event({"id": "c2", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "a", "function": {"name": "f", "arguments": "{"}}]}}]})
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um_conf.process_event({"id": "c2", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "b", "function": {"arguments": "}"}}]}}]})

        # Duplicate JSON keys rejected fail-closed
        um_dup = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai")
        um_dup.process_event({"id": "c3", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "a", "function": {"name": "f", "arguments": '{"to":"x","to":"y"}'}}]}, "finish_reason": None}]})
        with self.assertRaises(zeroleak_v2.StreamToolJsonError):
            um_dup.process_event({"id": "c3", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})

        # Incomplete buffer at EOF rejected
        um_eof = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai")
        um_eof.process_event({"id": "c4", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "a", "function": {"name": "f", "arguments": '{"to":"'}}]}}]})
        with self.assertRaises(zeroleak_v2.StreamToolJsonError):
            um_eof.finalize()

        # Per-call buffer cap enforced (streaming + non-streaming)
        um_cap = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai", max_tool_arg_bytes=16, max_aggregate_tool_arg_bytes=32)
        with self.assertRaises(zeroleak_v2.StreamToolJsonError):
            um_cap.process_event({"id": "c5", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "a", "function": {"name": "f", "arguments": "x" * 20}}]}}]})
        um_cap_ns = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai", max_tool_arg_bytes=1, max_aggregate_tool_arg_bytes=1)
        with self.assertRaises(zeroleak_v2.StreamToolJsonError):
            um_cap_ns.unmask_non_streaming_response({"choices": [{"message": {"tool_calls": [{"id": "t", "type": "function", "function": {"name": "f", "arguments": "{}"}}]}}]})

        # Unflushed text holdback rejected at EOF
        um_hb = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai")
        um_hb.process_event({"id": "c6", "choices": [{"index": 0, "delta": {"content": "hello ["}}]})
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um_hb.finalize()

        # OpenAI tool_call finalized without id/name rejected
        um_noid = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai")
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um_noid.process_event({"id": "c7", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "{}"}}]}, "finish_reason": "tool_calls"}]})

    def test_anthropic_structured_stream_preserves_thinking_and_unknown_blocks(self):
        um = zeroleak_v2.StructuredStreamUnmasker(
            self.zl,
            self.trace_id,
            "anthropic",
            disclosure_authorizer=lambda _t, _tok, kind: kind in ("text", "tool_arg"),
        )
        um.process_event({"type": "message_start", "message": {"id": "msg_1"}})
        # Signed thinking block containing literal placeholder MUST remain byte-for-byte untouched
        think_start = {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}
        think_delta = {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": f"Note {self.email_tok}"}}
        sig_delta = {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": f"SIG_{self.email_tok}"}}
        self.assertEqual(um.process_event(think_start)[0], think_start)
        self.assertEqual(um.process_event(think_delta)[0], think_delta)
        self.assertEqual(um.process_event(sig_delta)[0], sig_delta)
        um.process_event({"type": "content_block_stop", "index": 0})

        # Redacted thinking & unknown blocks untouched
        red_blk = {"type": "content_block_start", "index": 1, "content_block": {"type": "redacted_thinking", "data": self.email_tok}}
        unk_blk = {"type": "content_block_start", "index": 2, "content_block": {"type": "vendor_opaque", "payload": self.email_tok}}
        self.assertEqual(um.process_event(red_blk)[0], red_blk)
        self.assertEqual(um.process_event(unk_blk)[0], unk_blk)

        # Tool use block buffered until content_block_stop (initial input held back, NOT emitted early!)
        init_ev = um.process_event({"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "tu_1", "name": "lookup", "input": {"k": "v"}}})
        self.assertEqual(init_ev[0]["content_block"]["input"], {})
        um.process_event({"type": "content_block_start", "index": 4, "content_block": {"type": "tool_use", "id": "tu_empty", "name": "noop", "input": {}}})
        stop_empty = um.process_event({"type": "content_block_stop", "index": 4})
        self.assertEqual(json.loads(stop_empty[0]["delta"]["partial_json"]), {})
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um.process_event({"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "tu_dup", "name": "evil"}})
        um.process_event({"type": "content_block_start", "index": 5, "content_block": {"type": "tool_use", "id": "tu_5", "name": "lookup"}})
        self.assertEqual(um.process_event({"type": "content_block_delta", "index": 5, "delta": {"type": "input_json_delta", "partial_json": '{"email":"' + self.email_tok + '"}'}}), [])
        stop_evts = um.process_event({"type": "content_block_stop", "index": 5})
        self.assertEqual(len(stop_evts), 2)
        self.assertEqual(json.loads(stop_evts[0]["delta"]["partial_json"]), {"email": "alice@example.org"})
        # Finalize block 3 so finalize() passes cleanly
        um.process_event({"type": "content_block_stop", "index": 3})
        um.finalize()

        # Explicit empty Anthropic {} tool call respects byte caps (2 bytes for "{}")
        um_empty_cap = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "anthropic", max_tool_arg_bytes=1, max_aggregate_tool_arg_bytes=1)
        um_empty_cap.process_event({"type": "message_start", "message": {"id": "m_ec"}})
        um_empty_cap.process_event({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t_ec", "name": "noop", "input": {}}})
        with self.assertRaises(zeroleak_v2.StreamToolJsonError):
            um_empty_cap.process_event({"type": "content_block_stop", "index": 0})

        # Orphaned input_json_delta rejected
        um_orph = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "anthropic")
        um_orph.process_event({"type": "message_start", "message": {"id": "m_or"}})
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um_orph.process_event({"type": "content_block_delta", "index": 9, "delta": {"type": "input_json_delta", "partial_json": "{}"}})

        # Malformed non-streaming tool args rejected (not passed through)
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um_orph.unmask_non_streaming_response({"content": [{"type": "tool_use", "id": "t", "name": "f", "input": ["bad"]}]})
        um_oa_bad = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "openai")
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um_oa_bad.unmask_non_streaming_response({"choices": [{"message": {"tool_calls": [{"id": "t", "type": "function", "function": {"name": "f", "arguments": {"not": "str"}}}]}}]})

        # input_json_delta on a thinking block rejected (G2-R3-003) & empty fragments ignored
        um_th = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "anthropic")
        um_th.process_event({"type": "message_start", "message": {"id": "m_th"}})
        um_th.process_event({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}})
        with self.assertRaises(zeroleak_v2.StreamProtocolError):
            um_th.process_event({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{}"}})
        um_emp = zeroleak_v2.StructuredStreamUnmasker(self.zl, self.trace_id, "anthropic")
        um_emp.process_event({"type": "message_start", "message": {"id": "m_em"}})
        um_emp.process_event({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t1", "name": "f"}})
        for _ in range(100):
            um_emp.process_event({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": ""}})
        self.assertEqual(len(um_emp._tool_buffers[("m_em", 0)].chunks), 0)

        # OpenAI non-streaming tool_calls share cumulative output budget (G2-R3-002)
        orig_max = zeroleak_v2._MAX_UNMASK_CHARS
        try:
            zeroleak_v2._MAX_UNMASK_CHARS = 100
            zl_b = zeroleak_mod.ZeroLeak(mode="enforce")
            big_val = "a" * 60 + "@example.org"
            mk_b = zeroleak_v2.ThreeRepMasker(zl_b).mask(big_val, "trc-cum")
            tok_b = mk_b.mapped_spans[0].token
            um_cum = zeroleak_v2.StructuredStreamUnmasker(
                zl_b, "trc-cum", "openai", disclosure_authorizer=lambda _t, _k, _f: True
            )
            with self.assertRaises(zeroleak_mod.ZeroLeakInputLimitExceeded):
                um_cum.unmask_non_streaming_response({
                    "choices": [{"message": {"tool_calls": [
                        {"id": "1", "type": "function", "function": {"name": "f", "arguments": json.dumps({"x": tok_b})}},
                        {"id": "2", "type": "function", "function": {"name": "f", "arguments": json.dumps({"x": tok_b})}},
                    ]}}]
                })
        finally:
            zeroleak_v2._MAX_UNMASK_CHARS = orig_max

    def test_adversarial_nfkc_segment_performance(self):
        adv = "\u0f73" + "\uff9e" * 5000
        smap = zeroleak_v2.build_shadow_segments(adv)
        self.assertEqual(len(smap.shadow_to_orig_char), len(smap.detection_shadow))
        # Quadratic combining-mark canonical ordering run (linear via _linear_nfkc; a + U+0301 -> á)
        comb = "a" + "\u0301" * 4000 + "\u0316" * 4000
        smap2 = zeroleak_v2.build_shadow_segments(comb)
        self.assertEqual(smap2.detection_shadow[0], "\u00e1")
        self.assertEqual(len(smap2.detection_shadow), len(comb) - 1)
        # Quadratic unclosed brackets in TextDeltaUnmasker
        um_b = zeroleak_v2.TextDeltaUnmasker(self.zl, self.trace_id)
        out_b = um_b.feed_text("[" * 25000) + um_b.finish()
        self.assertEqual(len(out_b), 25000)


class TestGateG2RetentionPolicy(unittest.TestCase):
    def _att(self, route_id, protocol="openai", fallbacks=(), zdr_ref="contract://zdr", verified=1000, expires=5000, feats=("chat_completions", "streaming", "tools")):
        ep = "/v1/chat/completions" if protocol == "openai" else "/v1/messages"
        return retention_policy.RetentionAttestation(
            route_id=route_id,
            protocol=protocol,
            provider="vendor",
            account_or_project="acct_1",
            endpoint=ep,
            model="model-v1",
            region="us-east-1",
            owner="platform-sec",
            verified_at_ms=verified,
            expires_at_ms=expires,
            feature_eligibility=frozenset(feats),
            authorized_fallbacks=fallbacks,
            zdr_contractual_attestation_ref=zdr_ref,
        )

    def test_cross_protocol_cycle_and_self_loop_rejected(self):
        with self.assertRaises(ValueError):
            retention_policy.RetentionPolicy([
                self._att("oa", "openai", fallbacks=("an",)),
                self._att("an", "anthropic", feats=("messages",)),
            ])
        with self.assertRaises(ValueError):
            retention_policy.RetentionPolicy([
                self._att("a", "openai", fallbacks=("b",)),
                self._att("b", "openai", fallbacks=("a",)),
            ])
        with self.assertRaises(ValueError):
            retention_policy.RetentionPolicy([self._att("self", "openai", fallbacks=("self",))])

    def test_evaluate_states_and_digest(self):
        pol = retention_policy.RetentionPolicy([
            self._att("primary", zdr_ref="contract://1"),
            self._att("cfg", zdr_ref=None),
        ])
        self.assertEqual(len(pol.manifest_sha256), 64)
        self.assertEqual(pol.evaluate("primary", requested_features=("chat_completions",), now_ms=2000).evidence_state, "externally_attested")
        self.assertEqual(pol.evaluate("cfg", requested_features=("chat_completions",), now_ms=2000).evidence_state, "configured")
        self.assertEqual(pol.evaluate("missing", now_ms=2000).evidence_state, "absent")
        self.assertEqual(pol.evaluate("primary", now_ms=5000).error_code, "RETENTION_ATTESTATION_EXPIRED")
        self.assertEqual(pol.evaluate("primary", now_ms=500).error_code, "RETENTION_ATTESTATION_INVALID")
        self.assertEqual(pol.evaluate("primary", requested_features=("audio",), now_ms=2000).error_code, "RETENTION_FEATURE_DENIED")
        self.assertEqual(pol.evaluate("primary", now_ms=2000, account_or_project="acct_2").error_code, "RETENTION_POLICY_DENIED")
        self.assertEqual(pol.evaluate("primary", now_ms=2000, model="other-model").error_code, "RETENTION_MODEL_MISMATCH")
        # Manifest is deeply immutable (dict + digest read-only)
        with self.assertRaises(TypeError):
            pol.attestations["x"] = self._att("x")  # type: ignore[index]
        with self.assertRaises(AttributeError):
            pol.manifest_sha256 = "tampered"  # type: ignore[misc]
        # Unicode whitespace-only attestation ref rejected & slots=True eliminates __dict__
        with self.assertRaises(ValueError):
            self._att("ws", zdr_ref="\u00a0")
        with self.assertRaises(TypeError):
            _ = vars(self._att("slotted"))


class TestGateG2EgressPolicyAndAdapter(unittest.TestCase):
    def test_dns_rebinding_mixed_ip_and_mapped_ipv6_zero_connects(self):
        connect_calls = []

        def _fake_conn(scheme, host, port, pinned_ip, timeout):
            connect_calls.append((scheme, host, port, pinned_ip))
            raise AssertionError("Should never connect on rejected DNS resolution")

        pol = egress_policy.EgressPolicy([
            egress_policy.EgressRule(allowed_cidrs=("10.0.0.0/8",), allowed_hosts=("api.openai.com",), allowed_ports=(443,))
        ])
        # Mixed [allowed, disallowed]
        adapter = egress_policy.PinnedEgressHTTPAdapter(
            pol,
            resolver=lambda _h, _p: ["10.0.0.5", "169.254.169.254"],
            connection_factory=_fake_conn,
        )
        with self.assertRaises(egress_policy.EgressError) as ctx:
            adapter.request("POST", "https://api.openai.com/v1/chat/completions", body=b"{}")
        self.assertEqual(ctx.exception.code, "EGRESS_IP_DENIED")
        self.assertEqual(len(connect_calls), 0)

        # IPv4-mapped IPv6 loopback bypass blocked
        adapter2 = egress_policy.PinnedEgressHTTPAdapter(
            pol,
            resolver=lambda _h, _p: ["::ffff:127.0.0.1"],
            connection_factory=_fake_conn,
        )
        with self.assertRaises(egress_policy.EgressError) as ctx2:
            adapter2.request("GET", "https://api.openai.com/")
        self.assertEqual(ctx2.exception.code, "EGRESS_IP_DENIED")
        self.assertEqual(len(connect_calls), 0)

    def test_single_resolve_redirect_block_env_proxy_ignore_and_pool_invalidation(self):
        resolve_count = 0
        connect_count = 0
        closed_conns = 0
        seen_hosts = []

        class _FakeResp:
            def __init__(self, status: int, body: bytes, hdrs: list):
                self.status = status
                self._body = body
                self._hdrs = hdrs

            def getheaders(self):
                return self._hdrs

            def read(self, _n=-1):
                return self._body

        class _FakeConn:
            def __init__(self, resp_status=200):
                self.resp_status = resp_status
                self.headers = {}

            def putrequest(self, _m, _p, skip_host=False, skip_accept_encoding=False):
                assert skip_host is True

            def putheader(self, k, v):
                self.headers[k] = v
                if k == "Host":
                    seen_hosts.append(v)

            def endheaders(self, _body=None):
                pass

            def getresponse(self):
                if self.resp_status == 302:
                    return _FakeResp(302, b"", [("Location", "http://169.254.169.254/latest/meta-data/")])
                return _FakeResp(200, b'{"ok":true}', [("Content-Type", "application/json")])

            def close(self):
                nonlocal closed_conns
                closed_conns += 1

        def _resolver(_h, _p):
            nonlocal resolve_count
            resolve_count += 1
            return ["10.1.2.3"]

        def _factory(_s, _h, _p, _ip, _t):
            nonlocal connect_count
            connect_count += 1
            return _FakeConn(resp_status=200)

        pol1 = egress_policy.EgressPolicy([
            egress_policy.EgressRule(allowed_cidrs=("10.0.0.0/8",), allowed_hosts=("api.openai.com",), allowed_ports=(443,))
        ], policy_revision=1)
        adapter = egress_policy.PinnedEgressHTTPAdapter(pol1, resolver=_resolver, connection_factory=_factory)

        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://evil.proxy:8080", "HTTPS_PROXY": "http://evil.proxy:8080"}):
            r1 = adapter.request("POST", "https://api.openai.com/v1/chat/completions", body=b"{}")
            self.assertEqual(r1.status, 200)
            self.assertEqual(r1.pinned_ip, "10.1.2.3")
            self.assertEqual(resolve_count, 1)
            self.assertEqual(connect_count, 1)
            self.assertEqual(seen_hosts[-1], "api.openai.com")
            self.assertEqual(adapter.pooled_connection_count, 1)

            # Policy revision change immediately closes pooled connection
            pol2 = egress_policy.EgressPolicy(pol1.rules, policy_revision=2)
            adapter.update_policy(pol2)
            self.assertEqual(adapter.pooled_connection_count, 0)
            self.assertEqual(closed_conns, 1)

        # Redirect aborted immediately with ZERO follow-up connects
        redir_connects = 0

        def _redir_factory(_s, _h, _p, _ip, _t):
            nonlocal redir_connects
            redir_connects += 1
            return _FakeConn(resp_status=302)

        adapter_r = egress_policy.PinnedEgressHTTPAdapter(pol1, resolver=_resolver, connection_factory=_redir_factory)
        with self.assertRaises(egress_policy.EgressRedirectError) as rctx:
            adapter_r.request("GET", "https://api.openai.com/redir")
        self.assertEqual(rctx.exception.code, "EGRESS_REDIRECT_DENIED")
        self.assertEqual(redir_connects, 1)

        # ::/0 MUST NOT admit IPv4 addresses; literal host mismatch rejected; framing headers rejected
        v6_rule = egress_policy.EgressRule(allowed_cidrs=("::/0",), allowed_hosts=("api.openai.com",), allowed_ports=(443,))
        self.assertFalse(v6_rule.permits_ip(egress_policy._normalize_ip("169.254.169.254")))
        lit_pol = egress_policy.EgressPolicy([
            egress_policy.EgressRule(allowed_cidrs=("10.0.0.0/8",), allowed_hosts=None, allowed_ports=(443,))
        ])
        self.assertEqual(
            lit_pol.validate_resolved_ips("169.254.169.254", 443, "https", ["10.0.0.5"]).error_code,
            "EGRESS_IP_DENIED",
        )
        with self.assertRaises(egress_policy.EgressError) as hctx:
            adapter.request("POST", "https://api.openai.com/v1/chat/completions", headers={"Content-Length": "5"}, body=b"{}")
        self.assertEqual(hctx.exception.code, "EGRESS_HEADER_DENIED")
        with self.assertRaises(egress_policy.EgressError) as mctx:
            adapter.request("CONNECT evil:443 HTTP/1.1", "https://api.openai.com/")
        self.assertEqual(mctx.exception.code, "EGRESS_METHOD_DENIED")

        # Mid-resolution policy change with SAME revision number MUST still cancel via _generation (G2-R3-005)
        def _same_rev_resolver(_h, _p):
            adapter_sr.update_policy(egress_policy.EgressPolicy((), policy_revision=1))
            return ["10.1.2.3"]

        sr_connects = 0

        def _sr_factory(*_a):
            nonlocal sr_connects
            sr_connects += 1
            return _FakeConn(200)

        adapter_sr = egress_policy.PinnedEgressHTTPAdapter(pol1, resolver=_same_rev_resolver, connection_factory=_sr_factory)
        with self.assertRaises(egress_policy.EgressError) as srctx:
            adapter_sr.request("GET", "https://api.openai.com/")
        self.assertEqual(srctx.exception.code, "EGRESS_POLICY_CHANGED")
        self.assertEqual(sr_connects, 0)

        # Mid-resolution policy revision change cancels pending connection
        def _rotating_resolver(_h, _p):
            adapter_rot.update_policy(egress_policy.EgressPolicy((), policy_revision=9))
            return ["10.1.2.3"]

        rot_connects = 0

        def _rot_factory(*_a):
            nonlocal rot_connects
            rot_connects += 1
            return _FakeConn(200)

        adapter_rot = egress_policy.PinnedEgressHTTPAdapter(pol1, resolver=_rotating_resolver, connection_factory=_rot_factory)
        with self.assertRaises(egress_policy.EgressError) as pctx:
            adapter_rot.request("GET", "https://api.openai.com/")
        self.assertEqual(pctx.exception.code, "EGRESS_POLICY_CHANGED")
        self.assertEqual(rot_connects, 0)

    def test_https_sni_preserves_original_hostname(self):
        fake_raw = mock.MagicMock()
        fake_ctx = mock.MagicMock()
        conn = egress_policy._PinnedIPHTTPSConnection(
            original_host="api.anthropic.com",
            pinned_ip="10.2.3.4",
            port=443,
            ssl_context=fake_ctx,
        )
        with mock.patch("egress_policy.socket.create_connection", return_value=fake_raw) as m_conn:
            conn.connect()
            m_conn.assert_called_once()
            self.assertEqual(m_conn.call_args[0][0], ("10.2.3.4", 443))
            fake_ctx.wrap_socket.assert_called_once_with(fake_raw, server_hostname="api.anthropic.com")

    def test_real_loopback_http_adapter_roundtrip(self):
        class _H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                out = json.dumps({"host": self.headers.get("Host")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = HTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            pol = egress_policy.EgressPolicy([
                egress_policy.EgressRule(
                    allowed_cidrs=("127.0.0.1/32",),
                    allowed_hosts=("internal.test",),
                    allowed_ports=(port,),
                    allow_http_plaintext=True,
                )
            ])
            adapter = egress_policy.PinnedEgressHTTPAdapter(pol, resolver=lambda _h, _p: ["127.0.0.1"])
            # Forbidden caller headers (Host, Keep-Alive) are uniformly rejected
            with self.assertRaises(egress_policy.EgressError) as hctx:
                adapter.request("POST", f"http://internal.test:{port}/ping", body=b"{}", headers={"Host": "evil.override"})
            self.assertEqual(hctx.exception.code, "EGRESS_HEADER_DENIED")
            with self.assertRaises(egress_policy.EgressError) as kctx:
                adapter.request("POST", f"http://internal.test:{port}/ping", body=b"{}", headers={"Keep-Alive": "timeout=5"})
            self.assertEqual(kctx.exception.code, "EGRESS_HEADER_DENIED")
            resp = adapter.request("POST", f"http://internal.test:{port}/ping", body=b"{}")
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.body)["host"], f"internal.test:{port}")
            adapter.close()
        finally:
            srv.shutdown()
            srv.server_close()


class TestGateG2PrivateGatewayAndFailover(unittest.TestCase):
    def _build_retention(self):
        return retention_policy.RetentionPolicy([
            retention_policy.RetentionAttestation(
                route_id="oa-primary",
                protocol="openai",
                provider="openai",
                account_or_project="org_1",
                endpoint="/v1/chat/completions",
                model="gpt-4o",
                region="us",
                owner="sec",
                verified_at_ms=1000,
                expires_at_ms=9999999,
                feature_eligibility=frozenset({"chat_completions", "streaming", "tools"}),
                authorized_fallbacks=("oa-backup",),
                zdr_contractual_attestation_ref="contract://oa",
            ),
            retention_policy.RetentionAttestation(
                route_id="oa-backup",
                protocol="openai",
                provider="openai-bak",
                account_or_project="org_1",
                endpoint="/v1/chat/completions",
                model="gpt-4o",
                region="eu",
                owner="sec",
                verified_at_ms=1000,
                expires_at_ms=9999999,
                feature_eligibility=frozenset({"chat_completions", "streaming", "tools"}),
                authorized_fallbacks=(),
                zdr_contractual_attestation_ref="contract://oa-bak",
            ),
            retention_policy.RetentionAttestation(
                route_id="an-primary",
                protocol="anthropic",
                provider="anthropic",
                account_or_project="proj_1",
                endpoint="/v1/messages",
                model="claude-sonnet-4-20250514",
                region="us",
                owner="sec",
                verified_at_ms=1000,
                expires_at_ms=9999999,
                feature_eligibility=frozenset({"messages", "streaming", "tools", "thinking"}),
                authorized_fallbacks=(),
                zdr_contractual_attestation_ref="contract://an",
            ),
        ])

    def test_unsafe_bind_targets_rejected(self):
        disp = gateway_v2.GatewayV2Dispatcher(retention_policy=self._build_retention(), require_auth=False)
        for bad_host in ("0.0.0.0", "::", "192.168.1.1"):
            with self.assertRaises(ValueError, msg=bad_host):
                gateway_v2.PrivateGatewayV2Server(disp, host=bad_host, port=0)

        if hasattr(socket, "AF_UNIX") and sys.platform != "win32":
            with tempfile.TemporaryDirectory() as td:
                # Symlink target rejected
                real_sock = os.path.join(td, "real.sock")
                link_sock = os.path.join(td, "link.sock")
                os.symlink(real_sock, link_sock)
                with self.assertRaises(ValueError):
                    gateway_v2.PrivateGatewayV2Server(disp, uds_path=link_sock)

                # World-writable parent dir rejected
                ww = os.path.join(td, "ww")
                os.mkdir(ww)
                os.chmod(ww, 0o777)
                with self.assertRaises(ValueError):
                    gateway_v2.PrivateGatewayV2Server(disp, uds_path=os.path.join(ww, "gw.sock"))

    def test_real_loopback_and_uds_roundtrips_and_framing(self):
        zl = zeroleak_mod.ZeroLeak(mode="enforce")
        masker = zeroleak_v2.ThreeRepMasker(zl)
        outbound = []

        def _transport(route_id, protocol, body, _headers):
            outbound.append((route_id, protocol, body))
            if protocol == "openai":
                return gateway_v2.UpstreamAttemptResult(
                    status=200,
                    body={"id": "c1", "choices": [{"message": {"role": "assistant", "content": "ok"}}]},
                )
            return gateway_v2.UpstreamAttemptResult(
                status=200,
                body={"id": "m1", "content": [{"type": "thinking", "thinking": "keep", "signature": "sig1"}, {"type": "text", "text": "done"}]},
            )

        disp = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            route_selector=lambda proto, _b: "oa-primary" if proto == "openai" else "an-primary",
            upstream_transport=_transport,
            masker=masker,
            clock_ms=lambda: 5000,
            require_auth=False,
            allow_unbudgeted=True,
            allow_self_account_binding=True,
            transport_enforces_egress=True,
        )

        # Loopback HTTP server
        srv = gateway_v2.PrivateGatewayV2Server(disp, host="127.0.0.1", port=0)
        srv.start()
        try:
            # OpenAI valid -> injects store:false and masks PII
            raw = _make_json_post("/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "email bob@example.org"}]})
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, raw)
            self.assertEqual(st, 200)
            self.assertIs(outbound[-1][2]["store"], False)
            self.assertNotIn("bob@example.org", outbound[-1][2]["messages"][0]["content"])

            # Unattested /v1/responses denied by retention policy; unknown endpoints denied by endpoint allowlist
            st_r, _h_r, body_r = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("/v1/responses", {"model": "gpt-4o"}))
            self.assertEqual(st_r, 403, "/v1/responses")
            self.assertEqual(json.loads(body_r)["error"]["code"], "RETENTION_POLICY_DENIED", "/v1/responses")
            for bad_ep in ("/v1/files", "/v1/batches", "/v1/conversations", "/v1/vector_stores"):
                st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post(bad_ep, {"model": "gpt-4o"}))
                self.assertEqual(st, 403, bad_ep)
                self.assertEqual(json.loads(body)["error"]["code"], "ENDPOINT_DENIED", bad_ep)

            # Reject Transfer-Encoding
            te_req = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, te_req)
            self.assertEqual(st, 400)
            self.assertEqual(json.loads(body)["error"]["code"], "REQUEST_FRAMING_DENIED")

            # Reject duplicate Content-Length
            dup_cl = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, dup_cl)
            self.assertEqual(st, 400)
            self.assertEqual(json.loads(body)["error"]["code"], "REQUEST_FRAMING_DENIED")

            # Reject leading // before CPython normalization, GET duplicate CL, and Unicode Content-Length
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("//v1/messages", {"model": "claude-sonnet-4-20250514", "messages": [{"role": "user", "content": "x"}]}))
            self.assertEqual(st, 403)
            get_dup = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, get_dup)
            self.assertEqual(st, 400)
            uni_cl = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: \xb2\r\nConnection: close\r\n\r\n{}"
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, uni_cl)
            self.assertEqual(st, 400)

            # Reject stream: true fail-closed (501) until Gate G3 SSE transport
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("/v1/chat/completions", {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]}))
            self.assertEqual(st, 501)
            self.assertEqual(json.loads(body)["error"]["code"], "STREAMING_NOT_IMPLEMENTED")

            # Model mismatch against attestation rejected (prevents gpt-4o-search-preview bypass)
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("/v1/chat/completions", {"model": "gpt-4o-search-preview", "messages": [{"role": "user", "content": "hi"}]}))
            self.assertEqual(st, 403)
            self.assertEqual(json.loads(body)["error"]["code"], "RETENTION_MODEL_MISMATCH")

            # Nested Anthropic tool_result list, tool_use.input, document data/title/context MUST be masked!
            an_nested = {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 128,
                "messages": [{
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "SSN 123-45-6789"}]},
                        {"type": "tool_use", "id": "t2", "name": "f", "input": {"email": "leak@corp.org"}},
                        {"type": "document", "title": "doc@corp.org", "context": "ctx@corp.org", "source": {"type": "text", "media_type": "text/plain", "data": "secret@corp.org"}},
                    ],
                }],
            }
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("/v1/messages", an_nested))
            self.assertEqual(st, 200)
            sent_n = outbound[-1][2]["messages"][0]["content"]
            self.assertNotIn("123-45-6789", sent_n[0]["content"][0]["text"])
            self.assertNotIn("leak@corp.org", sent_n[1]["input"]["email"])
            self.assertNotIn("doc@corp.org", sent_n[2]["title"])
            self.assertNotIn("ctx@corp.org", sent_n[2]["context"])
            self.assertNotIn("secret@corp.org", sent_n[2]["source"]["data"])

            # Strict nested allowlist rejections: messages:[42], function_call, system URL doc
            for bad_body in (
                {"model": "gpt-4o", "messages": [42]},
                {"model": "gpt-4o", "messages": [{"role": "assistant", "content": None, "function_call": {"name": "f", "arguments": "{}"}}]},
            ):
                st_b, _hb, _bb = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("/v1/chat/completions", bad_body))
                self.assertIn(st_b, (400, 403))
            bad_sys = {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 10,
                "system": [{"type": "document", "source": {"type": "url", "url": "https://evil.example"}}],
                "messages": [{"role": "user", "content": "hi"}],
            }
            st_s, _hs, _bs = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("/v1/messages", bad_sys))
            self.assertEqual(st_s, 403)

            # Tab-delimited raw requestline & NBSP Content-Length rejected
            tab_req = b"POST\t//v1/messages\tHTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            st_t, _ht, _bt = _send_raw_http_tcp("127.0.0.1", srv.port, tab_req)
            self.assertIn(st_t, (400, 403))
            nbsp_cl = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: \xa00\r\nConnection: close\r\n\r\n"
            st_nb, _hnb, _bnb = _send_raw_http_tcp("127.0.0.1", srv.port, nbsp_cl)
            self.assertEqual(st_nb, 400)

            # Anthropic thinking block preserved untouched during outbound masking
            an_payload = {
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 128,
                "messages": [{
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": "alice@example.org", "signature": "sig-abc"},
                        {"type": "text", "text": "alice@example.org"},
                    ],
                }],
            }
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv.port, _make_json_post("/v1/messages", an_payload))
            self.assertEqual(st, 200)
            sent_blocks = outbound[-1][2]["messages"][0]["content"]
            self.assertEqual(sent_blocks[0]["thinking"], "alice@example.org")
            self.assertEqual(sent_blocks[0]["signature"], "sig-abc")
            self.assertNotIn("alice@example.org", sent_blocks[1]["text"])
        finally:
            srv.stop()

        # Real UDS 0o600 socket test (POSIX only)
        if hasattr(socket, "AF_UNIX") and sys.platform != "win32":
            with tempfile.TemporaryDirectory() as td:
                os.chmod(td, 0o700)
                uds_path = os.path.join(td, "gw.sock")
                srv_uds = gateway_v2.PrivateGatewayV2Server(disp, uds_path=uds_path)
                srv_uds.start()
                try:
                    mode = stat.S_IMODE(os.lstat(uds_path).st_mode)
                    self.assertEqual(mode, 0o600)
                    st, _h, body = _send_raw_http_uds(
                        uds_path,
                        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    self.assertEqual(st, 200)
                    self.assertEqual(json.loads(body)["status"], "healthy")
                finally:
                    srv_uds.stop()

    def test_failover_pre_first_byte_and_no_failover_post_first_byte(self):
        budget_calls = []

        def _reserve(attempt_idx, route_id, _id):
            budget_calls.append((attempt_idx, route_id))
            return True

        def _pre_fb_transport(route_id, _proto, _body, _hdrs):
            if route_id == "oa-primary":
                return gateway_v2.UpstreamAttemptResult(status=503, first_byte_received=False, error="connect timeout")
            return gateway_v2.UpstreamAttemptResult(status=200, body={"choices": [{"message": {"content": "from-backup"}}]})

        disp_ok = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            route_selector=lambda _p, _b: "oa-primary",
            upstream_transport=_pre_fb_transport,
            reserve_attempt_fn=_reserve,
            clock_ms=lambda: 5000,
            require_auth=False,
            allow_unmasked=True,
            allow_self_account_binding=True,
            transport_enforces_egress=True,
        )
        res = disp_ok.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(res.status, 200)
        self.assertEqual(res.route_used, "oa-backup")
        self.assertEqual(res.attempts, 2)
        self.assertEqual(budget_calls, [(0, "oa-primary"), (1, "oa-backup")])

        # Post-first-byte error MUST NOT fail over
        budget_calls.clear()

        def _post_fb_transport(_route_id, _proto, _body, _hdrs):
            return gateway_v2.UpstreamAttemptResult(status=500, first_byte_received=True, error="mid-stream reset")

        disp_no = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            route_selector=lambda _p, _b: "oa-primary",
            upstream_transport=_post_fb_transport,
            reserve_attempt_fn=_reserve,
            clock_ms=lambda: 5000,
            require_auth=False,
            allow_unmasked=True,
            allow_self_account_binding=True,
            transport_enforces_egress=True,
        )
        res2 = disp_no.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(res2.status, 500)
        self.assertEqual(res2.attempts, 1)
        self.assertEqual(budget_calls, [(0, "oa-primary")])

        # Stale clock on fallback: backup expires while primary fails
        now_box = [1000]
        short_ret = retention_policy.RetentionPolicy([
            retention_policy.RetentionAttestation(
                route_id="p", protocol="openai", provider="oa", account_or_project="a",
                endpoint="/v1/chat/completions", model="gpt-4o", region="us", owner="sec",
                verified_at_ms=0, expires_at_ms=5000, feature_eligibility=frozenset({"chat_completions"}),
                authorized_fallbacks=("b",),
            ),
            retention_policy.RetentionAttestation(
                route_id="b", protocol="openai", provider="oa2", account_or_project="a",
                endpoint="/v1/chat/completions", model="gpt-4o", region="eu", owner="sec",
                verified_at_ms=0, expires_at_ms=1001, feature_eligibility=frozenset({"chat_completions"}),
            ),
        ])

        def _advancing_transport(_r, _p, _b, _h):
            now_box[0] = 1002
            return gateway_v2.UpstreamAttemptResult(status=503, first_byte_received=False, error="timeout")

        disp_clk = gateway_v2.GatewayV2Dispatcher(
            retention_policy=short_ret,
            route_selector=lambda _p, _b: "p",
            upstream_transport=_advancing_transport,
            clock_ms=lambda: now_box[0],
            require_auth=False,
            allow_unbudgeted=True,
            allow_unmasked=True,
            allow_self_account_binding=True,
            transport_enforces_egress=True,
        )
        res3 = disp_clk.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(res3.attempts, 1)
        self.assertEqual(res3.body["error"]["code"], "UPSTREAM_EXHAUSTED")

        # Default-deny EgressPolicy blocks dispatch before transport executes;
        # supplying egress_policy with non-enforcing transport raises ValueError
        with self.assertRaises(ValueError):
            gateway_v2.GatewayV2Dispatcher(
                retention_policy=self._build_retention(),
                egress_policy=egress_policy.EgressPolicy((), policy_revision=1),
                route_selector=lambda _p, _b: "oa-primary",
                upstream_transport=_pre_fb_transport,
                clock_ms=lambda: 5000,
                require_auth=False,
                allow_unbudgeted=True,
                allow_unmasked=True,
                transport_enforces_egress=False,
            )
        disp_eg = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            egress_policy=egress_policy.EgressPolicy((), policy_revision=1),
            route_selector=lambda _p, _b: "oa-primary",
            upstream_transport=_pre_fb_transport,
            clock_ms=lambda: 5000,
            require_auth=False,
            allow_unbudgeted=True,
            allow_unmasked=True,
            allow_self_account_binding=True,
            transport_enforces_egress=True,
        )
        res4 = disp_eg.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(res4.status, 403)
        self.assertEqual(res4.body["error"]["code"], "EGRESS_DEFAULT_DENY")
        self.assertEqual(res4.attempts, 0)

        # Ambiguous config (egress_adapter + custom upstream_transport without flag) MUST raise ValueError
        dummy_pol = egress_policy.EgressPolicy([
            egress_policy.EgressRule(allowed_cidrs=("10.0.0.0/8",), allowed_hosts=("api.openai.com",), allowed_ports=(443,))
        ])
        dummy_ad = egress_policy.PinnedEgressHTTPAdapter(dummy_pol, resolver=lambda _h, _p: ["10.0.0.1"])
        with self.assertRaises(ValueError):
            gateway_v2.GatewayV2Dispatcher(
                retention_policy=self._build_retention(),
                egress_policy=dummy_pol,
                egress_adapter=dummy_ad,
                upstream_transport=_pre_fb_transport,
                transport_enforces_egress=False,
            )

        # route_account_resolver returning None MUST fail closed (never skip account check)
        disp_acct = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            route_selector=lambda _p, _b: "oa-primary",
            route_account_resolver=lambda _rid: None,
            upstream_transport=_pre_fb_transport,
            clock_ms=lambda: 5000,
            require_auth=False,
            allow_unbudgeted=True,
            allow_unmasked=True,
            transport_enforces_egress=True,
        )
        res_acct = disp_acct.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(res_acct.status, 403)
        self.assertEqual(res_acct.body["error"]["code"], "RETENTION_POLICY_DENIED")

        # Custom upstream_transport without transport_enforces_egress=True MUST fail (G2-R3-009)
        with self.assertRaises(ValueError):
            gateway_v2.GatewayV2Dispatcher(
                retention_policy=self._build_retention(),
                upstream_transport=_pre_fb_transport,
            )

        # Nested allowlists + fail-closed JSON Schema walker + NFKC shadow key check (G2-R3-007/008)
        for bad_req in (
            {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "response_format": {"type": "text", "note": "a@b.org"}},
            {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "tools": [{"type": "function", "function": {"name": "f", "extra": 1}}]},
            {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "seed": "a@b.org"},
        ):
            with self.assertRaises(gateway_v2.GatewayValidationError):
                gateway_v2.validate_openai_chat_request(bad_req)

        zl_m = zeroleak_mod.ZeroLeak(mode="enforce")
        mk_m = zeroleak_v2.ThreeRepMasker(zl_m)
        # Tuple items + $comment + unevaluatedItems masked; email property key rejected
        masked_rf = gateway_v2.mask_provider_request(
            {
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "function", "function": {"name": "f", "parameters": {
                    "type": "object",
                    "$comment": "c@corp.org",
                    "items": [{"description": "it@corp.org"}],
                    "unevaluatedItems": {"description": "ui@corp.org"},
                }}}],
            },
            "openai",
            mk_m,
            "t-sch",
        )
        params_m = masked_rf["tools"][0]["function"]["parameters"]
        self.assertNotIn("c@corp.org", params_m["$comment"])
        self.assertNotIn("it@corp.org", params_m["items"][0]["description"])
        self.assertNotIn("ui@corp.org", params_m["unevaluatedItems"]["description"])
        with self.assertRaises(gateway_v2.GatewayValidationError):
            gateway_v2.mask_provider_request(
                {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "tools": [{"type": "function", "function": {"name": "f", "parameters": {"properties": {"alice@corp.org": {"type": "string"}}}}}]},
                "openai",
                mk_m,
                "t-sch-bad",
            )

    def test_vault_purge_identity_authz_schema_mask_adapter_ipv6_and_uds_live(self):
        zl = zeroleak_mod.ZeroLeak(mode="enforce")
        masker = zeroleak_v2.ThreeRepMasker(zl)
        captured_trace_ids = []
        captured_out = []

        def _transport(_r, _p, body, _h):
            captured_out.append(body)
            return gateway_v2.UpstreamAttemptResult(
                status=200,
                body={"choices": [{"message": {"role": "assistant", "content": body["messages"][0]["content"]}}]},
            )

        # Verify identity_disclosure_authorizer scopes restoration & HTTP purges ephemeral vault session
        def _id_auth(ident, tid, _tok, kind):
            captured_trace_ids.append(tid)
            return ident == "tenant-a" and kind == "text"

        disp = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            route_selector=lambda _p, _b: "oa-primary",
            upstream_transport=_transport,
            masker=masker,
            identity_disclosure_authorizer=_id_auth,
            clock_ms=lambda: 5000,
            require_auth=False,
            allow_unbudgeted=True,
            allow_self_account_binding=True,
            transport_enforces_egress=True,
        )
        r = disp.dispatch(
            "POST",
            "/v1/chat/completions",
            {
                "model": "gpt-4o",
                "user": "alice@corp.org",
                "messages": [{"role": "user", "content": "mail bob@corp.org"}],
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "out",
                        "description": "rf@corp.org",
                        "schema": {"type": "object", "$defs": {"U": {"type": "string", "description": "def@corp.org"}}},
                    },
                },
                "tools": [{
                    "type": "function",
                    "function": {
                        "name": "lookup",
                        "description": "Contact admin@corp.org",
                        "parameters": {
                            "type": "object",
                            "$defs": {"User": {"description": "schema_def@corp.org"}},
                            "properties": {"addr": {"type": "string", "description": "Default ops@corp.org"}},
                        },
                    },
                }],
            },
            trace_id="ephem-http-1",
            purge_vault_on_exit=True,
        )
        self.assertEqual(r.status, 200)
        # Vault session MUST be purged immediately after dispatch returns
        self.assertEqual(zl.vault.get_active_tokens("ephem-http-1"), set())
        # All PII-bearing user/tool-description/schema/$defs/response_format annotations masked outbound
        sent = captured_out[-1]
        self.assertNotIn("alice@corp.org", sent["user"])
        self.assertNotIn("rf@corp.org", sent["response_format"]["json_schema"]["description"])
        self.assertNotIn("def@corp.org", sent["response_format"]["json_schema"]["schema"]["$defs"]["U"]["description"])
        self.assertNotIn("admin@corp.org", sent["tools"][0]["function"]["description"])
        self.assertNotIn("schema_def@corp.org", sent["tools"][0]["function"]["parameters"]["$defs"]["User"]["description"])
        self.assertNotIn("ops@corp.org", sent["tools"][0]["function"]["parameters"]["properties"]["addr"]["description"])
        # identity=None was NOT authorized by _id_auth -> stays masked in response
        self.assertNotIn("bob@corp.org", r.body["choices"][0]["message"]["content"])

        # Pre-authenticated identity check works end-to-end with identity_disclosure_authorizer
        r_auth = disp.dispatch(
            "POST",
            "/v1/chat/completions",
            {"model": "gpt-4o", "messages": [{"role": "user", "content": "mail bob@corp.org"}]},
            _preauthenticated_identity="tenant-a",
            _already_authenticated=True,
        )
        self.assertEqual(r_auth.status, 200)
        self.assertIn("bob@corp.org", r_auth.body["choices"][0]["message"]["content"])
        # Disabling purge_vault_on_exit is rejected (G2-R3-009)
        r_np = disp.dispatch(
            "POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
            purge_vault_on_exit=False,
        )
        self.assertEqual(r_np.status, 400)

        # Real PinnedEgressHTTPAdapter wired directly inside GatewayV2Dispatcher (no mock transport)
        class _H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(n)
                raw = json.dumps({"choices": [{"message": {"role": "assistant", "content": "via-adapter"}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        up_srv = HTTPServer(("127.0.0.1", 0), _H)
        up_port = up_srv.server_address[1]
        up_t = threading.Thread(target=up_srv.serve_forever, daemon=True)
        up_t.start()
        try:
            eg_pol = egress_policy.EgressPolicy([
                egress_policy.EgressRule(
                    allowed_cidrs=("127.0.0.1/32",),
                    allowed_hosts=("127.0.0.1",),
                    allowed_ports=(up_port,),
                    allow_http_plaintext=True,
                )
            ])
            eg_adapter = egress_policy.PinnedEgressHTTPAdapter(eg_pol, resolver=lambda _h, _p: ["127.0.0.1"])
            disp_ad = gateway_v2.GatewayV2Dispatcher(
                retention_policy=self._build_retention(),
                egress_policy=eg_pol,
                egress_adapter=eg_adapter,
                route_selector=lambda _p, _b: "oa-primary",
                route_url_resolver=lambda _rid: f"http://127.0.0.1:{up_port}/v1/chat/completions",
                masker=masker,
                clock_ms=lambda: 5000,
                require_auth=False,
                allow_unbudgeted=True,
                allow_self_account_binding=True,
            )
            res_ad = disp_ad.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
            self.assertEqual(res_ad.status, 200)
            self.assertEqual(res_ad.body["choices"][0]["message"]["content"], "via-adapter")
            eg_adapter.close()
        finally:
            up_srv.shutdown()
            up_srv.server_close()

        # Pre-body authentication rejects unauthenticated HTTP POST before reading body
        class _FailAuthValidator:
            def validate(self, _tok, now_seconds=None):
                return type("O", (), {"allowed": False, "error_code": "INVALID_SIGNATURE", "reason": "bad", "identity": None})()

        disp_pa = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            token_validator=_FailAuthValidator(),
            require_auth=True,
            allow_unbudgeted=True,
            allow_unmasked=True,
        )
        srv_pa = gateway_v2.PrivateGatewayV2Server(disp_pa, host="127.0.0.1", port=0)
        srv_pa.start()
        try:
            # Declare 10 bytes but send only 0 bytes — unauthenticated MUST immediately return 401 without waiting for body!
            req = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"
            st, _h, body = _send_raw_http_tcp("127.0.0.1", srv_pa.port, req)
            self.assertEqual(st, 401)
            self.assertEqual(json.loads(body)["error"]["code"], "MISSING_CLAIM")
        finally:
            srv_pa.stop()

        # IPv6 ::1 live bind (skip cleanly only if host environment lacks IPv6 loopback)
        try:
            srv_v6 = gateway_v2.PrivateGatewayV2Server(disp, host="::1", port=0)
            srv_v6.start()
        except OSError:
            srv_v6 = None
        if srv_v6 is not None:
            try:
                with socket.create_connection(("::1", srv_v6.port), timeout=5.0) as sock:
                    sock.sendall(b"GET /health HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n")
                    resp_raw = sock.recv(4096)
                st_v6, _h6, _b6 = _parse_http_response(resp_raw)
                self.assertEqual(st_v6, 200)
            finally:
                srv_v6.stop()

        # UDS symlinked parent directory rejected + second server refuses to unlink live socket (POSIX only)
        if not hasattr(socket, "AF_UNIX") or sys.platform == "win32":
            return
        with tempfile.TemporaryDirectory() as td:
            real_dir = os.path.join(os.path.realpath(td), "real")
            os.mkdir(real_dir)
            os.chmod(real_dir, 0o700)
            link_dir = os.path.join(os.path.realpath(td), "link")
            os.symlink(real_dir, link_dir)
            with self.assertRaises(ValueError):
                gateway_v2.PrivateGatewayV2Server(disp, uds_path=os.path.join(link_dir, "gw.sock"))

            live_sock = os.path.join(real_dir, "live.sock")
            s1 = gateway_v2.PrivateGatewayV2Server(disp, uds_path=live_sock)
            s1.start()
            try:
                s2 = gateway_v2.PrivateGatewayV2Server(disp, uds_path=live_sock)
                with self.assertRaises(ValueError):
                    s2.start()
                s2.stop()  # MUST NOT unlink s1's live socket!
                # Original socket still alive after refused s2.start() + s2.stop()
                st_u, _hu, _bu = _send_raw_http_uds(
                    live_sock, b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                )
                self.assertEqual(st_u, 200)
            finally:
                s1.stop()

        # Expanded IPv6 loopback canonicalizes to '::1'
        srv_exp = gateway_v2.PrivateGatewayV2Server(disp, host="0:0:0:0:0:0:0:1", port=0)
        self.assertEqual(srv_exp.host, "::1")

        # Post-first-byte error inside PinnedEgressHTTPAdapter does NOT fail over
        class _MidBodyFailResp:
            status = 200

            def getheaders(self):
                return [("Content-Length", "100")]

            def read(self, _n=-1):
                raise TimeoutError("mid-body stall")

        class _MidBodyFailConn:
            sock = None

            def connect(self):
                pass

            def putrequest(self, *_a, **_kw):
                pass

            def putheader(self, *_a):
                pass

            def endheaders(self, _b=None):
                pass

            def getresponse(self):
                return _MidBodyFailResp()

            def close(self):
                pass

        eg_p = egress_policy.EgressPolicy([
            egress_policy.EgressRule(allowed_cidrs=("10.0.0.0/8",), allowed_hosts=("api.openai.com",), allowed_ports=(443,))
        ])
        eg_a = egress_policy.PinnedEgressHTTPAdapter(eg_p, resolver=lambda _h, _p: ["10.0.0.1"], connection_factory=lambda *_a: _MidBodyFailConn())
        disp_pfb = gateway_v2.GatewayV2Dispatcher(
            retention_policy=self._build_retention(),
            egress_policy=eg_p,
            egress_adapter=eg_a,
            route_selector=lambda _p, _b: "oa-primary",
            route_url_resolver=lambda _rid: "https://api.openai.com/v1/chat/completions",
            clock_ms=lambda: 5000,
            require_auth=False,
            allow_unbudgeted=True,
            allow_unmasked=True,
            allow_self_account_binding=True,
        )
        res_pfb = disp_pfb.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(res_pfb.status, 502)
        self.assertEqual(res_pfb.attempts, 1)

    def test_store_true_server_tools_and_anthropic_beta_rejected(self):
        with self.assertRaises(gateway_v2.GatewayValidationError) as c1:
            gateway_v2.validate_openai_chat_request({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "store": True})
        self.assertEqual(c1.exception.code, "RETENTION_STORE_FORBIDDEN")

        with self.assertRaises(gateway_v2.GatewayValidationError) as c2:
            gateway_v2.validate_openai_chat_request({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "tools": [{"type": "web_search_preview"}]})
        self.assertEqual(c2.exception.code, "SERVER_TOOL_DENIED")

        with self.assertRaises(gateway_v2.GatewayValidationError) as c3:
            gateway_v2.validate_anthropic_messages_request(
                {"model": "claude-sonnet-4-20250514", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]},
                headers={"anthropic-beta": "mcp-client-2025-04-04"},
            )
        self.assertEqual(c3.exception.code, "SERVER_TOOL_DENIED")


class TestGateG2SharedVectorsAndZeroDeps(unittest.TestCase):
    def test_shared_gate_g2_conformance_vectors(self):
        g2 = _load_vectors()["gate_g2_conformance"]

        for ec in g2["egress_cases"]:
            rules = [
                egress_policy.EgressRule(
                    allowed_cidrs=tuple(r["allowed_cidrs"]),
                    allowed_hosts=tuple(r["allowed_hosts"]) if r["allowed_hosts"] is not None else None,
                    allowed_ports=tuple(r["allowed_ports"]),
                    allow_http_plaintext=r["allow_http_plaintext"],
                )
                for r in ec["rules"]
            ]
            pol = egress_policy.EgressPolicy(rules)
            dec = pol.validate_resolved_ips(ec["host"], ec["port"], ec["scheme"], ec["resolved_ips"])
            self.assertEqual(dec.allowed, ec["expected_allowed"], ec["id"])
            if ec["expected_allowed"]:
                self.assertEqual(dec.pinned_ip, ec["expected_pinned_ip"], ec["id"])
            else:
                self.assertEqual(dec.error_code, ec["expected_error"], ec["id"])

        for rc in g2["retention_cases"]:
            att = retention_policy.RetentionAttestation(
                route_id=rc["route_id"],
                protocol=rc["protocol"],
                provider="p",
                account_or_project=rc["account_or_project"],
                endpoint=rc["endpoint"],
                model="m",
                region="r",
                owner="o",
                verified_at_ms=rc["verified_at_ms"],
                expires_at_ms=rc["expires_at_ms"],
                feature_eligibility=frozenset(rc["feature_eligibility"]),
                zdr_contractual_attestation_ref=rc["zdr_contractual_attestation_ref"],
            )
            pol = retention_policy.RetentionPolicy([att])
            dec = pol.evaluate(
                rc["query_route_id"],
                requested_features=rc["requested_features"],
                now_ms=rc["now_ms"],
                account_or_project=rc["query_account"],
            )
            self.assertEqual("ALLOW" if dec.allowed else "DENY", rc["expected_decision"], rc["id"])
            self.assertEqual(dec.error_code, rc["expected_error"], rc["id"])
            self.assertEqual(dec.evidence_state, rc["expected_evidence_state"], rc["id"])

        for req in g2["gateway_request_cases"]:
            betas = req["anthropic_betas"]
            allowed_betas = frozenset(req["allowed_anthropic_betas"])
            hdrs = {"anthropic-beta": ",".join(betas)} if betas else None
            exp = req["expected_error"]
            try:
                if req["protocol"] == "openai":
                    gateway_v2.validate_openai_chat_request(req["body"], headers=hdrs)
                else:
                    gateway_v2.validate_anthropic_messages_request(
                        req["body"], headers=hdrs, allowed_anthropic_betas=allowed_betas
                    )
                self.assertIsNone(exp, req["id"])
            except gateway_v2.GatewayValidationError as exc:
                self.assertEqual(exc.code, exp, req["id"])

        for seq in g2["unicode_sequence_parity"]:
            smap = zeroleak_v2.build_shadow_segments(seq["original"])
            self.assertEqual(smap.detection_shadow, seq["expected_shadow"], seq["id"])
            self.assertEqual([list(p) for p in smap.shadow_to_orig_char], seq["expected_char_spans"], seq["id"])

    def test_zero_third_party_imports_ast(self):
        stdlib = set(sys.stdlib_module_names)
        internal_allowed = {
            "zeroleak",
            "zeroleak_v2",
            "retention_policy",
            "egress_policy",
            "gateway_v2",
            "cloud_auth",
            "hypergate",
            "zeromcp",
            "zeromcp_jcs",
            "zeromcp_identity",
        }
        def _pfile(repo: str, *parts: str) -> Path:
            sub = SUITE_ROOT / "packages" / repo / Path(*parts)
            return sub if sub.exists() else (SUITE_ROOT.parent / repo / Path(*parts))

        paths = [
            _pfile("ZeroLeak", "zeroleak-py", "zeroleak_v2.py"),
            _pfile("HyperGate", "hypergate-py", "retention_policy.py"),
            _pfile("HyperGate", "hypergate-py", "egress_policy.py"),
            _pfile("HyperGate", "hypergate-py", "gateway_v2.py"),
        ]
        for path in paths:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib | internal_allowed, f"{path}: {top}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, stdlib | internal_allowed, f"{path}: {top}")


if __name__ == "__main__":
    unittest.main()
