#!/usr/bin/env python3
"""
ZeroStack v2.0 — 3-Tier Enterprise SLA Benchmark Suite (Gate G5)
================================================================
Measures and separates the three distinct latency regimes required by ADR-018 §3:
  - Tier 1 (v1.1 Composite Pipeline): ZeroLeak + HyperGate(500) + ZeroMCP +
    ZeroGuard + AgentTrace + ZeroLoop durable turn — SLA: p95 < 5.0 ms.
  - Tier 2 (v2.0 Local Enforcement vs. Persistent Durability):
      * Local in-process enforcement (SQL RO validation, Killswitch lease check,
        Webhook HMAC verification, ToolRegistry/Egress/ZeroLeak 3-rep masking)
      * Persistent SQLite WAL (`synchronous=FULL`) fsync transaction cost
        (BudgetLedgerV2 reserve+dispatch+settle & paired AuditOutboxV2 append)
  - Tier 3 (Multi-Worker Concurrency Saturation):
      * 1 / 8 / 32 concurrent threads hammering local enforcement and
        serialized SQLite WAL durable reserve/settle cycles, reporting
        p50 / p95 / p99 and throughput (ops/sec).

Emits `benchmarks/v2_sla_receipt.json` and `benchmarks/V2_SLA_BENCHMARK_REPORT.md`.
Zero third-party dependencies: 100% Python standard library.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import shutil
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

BENCH_DIR = Path(__file__).resolve().parent
SUITE_ROOT = BENCH_DIR.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import agenttrace, hypergate, zeroguard, zeroleak, zeroloop, zeromcp
from convergence_agent import generate_synthetic_tool_catalog, setup_zeromcp_financial_tools
from zerostack import (
    AuditOutboxV2,
    BudgetLedgerV2,
    KillswitchClient,
    KillswitchController,
    ThreeRepMasker,
    sign_webhook_payload,
    validate_readonly_sql,
    verify_webhook_signature,
)


def _pct(vals: List[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(int(round((len(s) - 1) * q)), len(s) - 1)
    return round(s[idx], 4)


def _stats_ms(vals_ms: List[float]) -> Dict[str, Any]:
    if not vals_ms:
        return {"n": 0, "p50_ms": None, "p90_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None}
    return {
        "n": len(vals_ms),
        "p50_ms": _pct(vals_ms, 0.50),
        "p90_ms": _pct(vals_ms, 0.90),
        "p95_ms": _pct(vals_ms, 0.95),
        "p99_ms": _pct(vals_ms, 0.99),
        "max_ms": round(max(vals_ms), 4),
    }


def bench_tier1_v11_composite(iterations: int = 300) -> Dict[str, Any]:
    td = tempfile.mkdtemp(prefix="zs_sla_t1_")
    try:
        catalog = generate_synthetic_tool_catalog(500)
        pruner = hypergate.ToolPruner(catalog)
        setup_zeromcp_financial_tools()
        tracer = agenttrace.AgentTracer(service_name="sla-t1", storage_dir=os.path.join(td, "trace"))
        guard = zeroguard.ZeroGuardEngine([
            zeroguard.PolicyRule("no-egress", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True, say="blocked")
        ])
        loop = zeroloop.DurableLoop(loop_id="sla_t1", storage_dir=os.path.join(td, "loop"))
        loop.start()
        mcp_req = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "compute_portfolio_risk", "arguments": {"portfolio_value": 500000.0, "volatility": 0.2}},
        }
        prompt = "Audit client Alice SSN 123-45-6789 card 4532-0151-1283-0366 risk"

        # Warmup
        for _ in range(15):
            m = zeroleak.mask(prompt, trace_id="warm")
            zeroleak.unmask(m, trace_id="warm")
            pruner.prune("portfolio Value at Risk VaR volatility", top_k=5, enable_toolpacks=False)
            guard.evaluate_tool_call("compute_portfolio_risk", {"portfolio_value": 500000.0})
            zeromcp.handle_single_request(mcp_req)

        lits_ms: List[float] = []
        for i in range(iterations):
            t0 = time.perf_counter()
            tid = f"t1_{i}"
            with tracer.span("turn") as sp:
                masked = zeroleak.mask(prompt, trace_id=tid)
                _ = pruner.prune("portfolio Value at Risk VaR volatility", top_k=5, enable_toolpacks=False)
                v = guard.evaluate_tool_call("compute_portfolio_risk", {"portfolio_value": 500000.0})
                if not v.allowed:
                    raise RuntimeError(f"ZeroGuard unexpectedly blocked: {v}")
                mcp_resp = zeromcp.handle_single_request(mcp_req)
                if "result" not in mcp_resp:
                    raise RuntimeError(f"ZeroMCP dispatch failed: {mcp_resp}")
                loop.step_start(f"s_{i}", {"k": i})
                loop.step_complete(outputs={"ok": True})
                _ = zeroleak.unmask(masked, trace_id=tid)
                sp.set_attribute("iter", i)
            lits_ms.append((time.perf_counter() - t0) * 1000.0)
        tracer.close()
        st = _stats_ms(lits_ms)
        st["sla_p95_limit_ms"] = 5.0
        st["sla_passed"] = bool(st["n"] > 0 and st["p95_ms"] is not None and st["p95_ms"] < 5.0)
        return st
    finally:
        shutil.rmtree(td, ignore_errors=True)


def bench_tier2_v20_split(local_iters: int = 500, tx_iters: int = 80) -> Dict[str, Any]:
    td = tempfile.mkdtemp(prefix="zs_sla_t2_")
    try:
        # 2A. Local enforcement hot paths (no disk fsync)
        sql_lits: List[float] = []
        for _ in range(local_iters):
            t0 = time.perf_counter()
            validate_readonly_sql("SELECT user_id, total FROM orders WHERE status = 'open' LIMIT 50", dialect="postgres")
            sql_lits.append((time.perf_counter() - t0) * 1000.0)

        ks_key = b"sla-killswitch-signing-key-32b!!"
        ctrl = KillswitchController(ks_key, "ks1", lease_duration_ms=60_000)
        client = KillswitchClient({"ks1": ks_key})
        client.apply_envelope(ctrl.issue_heartbeat("global", "all", lease_duration_ms=60_000))
        client.apply_envelope(ctrl.issue_heartbeat("tool", "sql.postgres.query", lease_duration_ms=60_000))
        ks_lits: List[float] = []
        for _ in range(local_iters):
            t0 = time.perf_counter()
            dec = client.check({"global": "all", "tool": "sql.postgres.query"})
            assert dec.allowed, f"Unexpected killswitch decision: {dec}"
            ks_lits.append((time.perf_counter() - t0) * 1000.0)

        wh_secret = b"sla-webhook-secret-key-32-bytes!"
        wh_body = b'{"event":"ticket.updated","id":42}'
        now_s = int(time.time())
        wh_sig = sign_webhook_payload(wh_secret, now_s, wh_body, delivery_id="del-1")
        wh_lits: List[float] = []
        for _ in range(local_iters):
            t0 = time.perf_counter()
            res = verify_webhook_signature(wh_secret, str(now_s), wh_sig, wh_body, delivery_id="del-1", now_s=now_s)
            assert res[0]
            wh_lits.append((time.perf_counter() - t0) * 1000.0)

        masker = ThreeRepMasker(zeroleak.ZeroLeak())
        mask_sample = "Customer SSN 123\u200b-45-6789 email alice@corp.example"
        zl3_lits: List[float] = []
        for i in range(local_iters):
            t0 = time.perf_counter()
            _ = masker.mask(mask_sample, trace_id=f"sla_{i}")
            zl3_lits.append((time.perf_counter() - t0) * 1000.0)

        # 2B. Persistent SQLite WAL synchronous=FULL fsync TX cost
        db_path = os.path.join(os.path.realpath(td), "sla_t2.db")
        ledger = BudgetLedgerV2(db_path, single_coordinator=True)
        outbox = AuditOutboxV2(budget_ledger=ledger, allow_plaintext_local=True)
        ledger.configure_scope("org", "acme", 100_000_000)
        tx_lits: List[float] = []
        paired_lits: List[float] = []
        for i in range(tx_iters):
            t0 = time.perf_counter()
            res = ledger.reserve({"org": "acme"}, 1000, idempotency_key=f"sla_r_{i}")
            ledger.mark_dispatched(res.reservation_id, audit_intent={"op": "sla", "i": i})
            ledger.settle(res.reservation_id, 500)
            tx_lits.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            with ledger.atomic_tx() as tx:
                outbox.append_in_tx(
                    tx,
                    event_type="SLA_TURN",
                    tenant_id="acme",
                    actor_principal="agent:acme:bench",
                    payload={"iter": i, "res": res.reservation_id},
                )
            paired_lits.append((time.perf_counter() - t1) * 1000.0)
        outbox.close()
        ledger.close()

        return {
            "local_enforcement": {
                "sql_readonly_validate": _stats_ms(sql_lits),
                "killswitch_lease_check": _stats_ms(ks_lits),
                "webhook_hmac_verify": _stats_ms(wh_lits),
                "zeroleak_3rep_mask": _stats_ms(zl3_lits),
            },
            "persistent_sqlite_full_fsync": {
                "budget_reserve_dispatch_settle_3tx": _stats_ms(tx_lits),
                "paired_audit_outbox_append_1tx": _stats_ms(paired_lits),
            },
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def bench_tier3_concurrency(workers_list: List[int] | None = None, ops_per_worker: int = 25) -> Dict[str, Any]:
    levels = workers_list or [1, 8, 32]
    results: Dict[str, Any] = {}
    td = tempfile.mkdtemp(prefix="zs_sla_t3_")
    try:
        ks_key = b"sla-killswitch-signing-key-32b!!"
        ctrl = KillswitchController(ks_key, "ks1", lease_duration_ms=60_000)
        client = KillswitchClient({"ks1": ks_key})
        client.apply_envelope(ctrl.issue_heartbeat("global", "all", lease_duration_ms=60_000))
        client.apply_envelope(ctrl.issue_heartbeat("tool", "sql.postgres.query", lease_duration_ms=60_000))

        # 3A. Local enforcement saturation across 1/8/32 workers
        local_sat: Dict[str, Any] = {}
        for w in levels:
            def _work_local(idx: int) -> List[float]:
                out = []
                for j in range(ops_per_worker * 4):
                    t0 = time.perf_counter()
                    validate_readonly_sql("SELECT id, amount FROM ledger WHERE id > 0 LIMIT 10", dialect="postgres")
                    dec = client.check({"global": "all", "tool": "sql.postgres.query"})
                    assert dec.allowed, f"Unexpected killswitch decision: {dec}"
                    out.append((time.perf_counter() - t0) * 1000.0)
                return out

            tw0 = time.perf_counter()
            all_lits: List[float] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=w) as pool:
                for chunk in pool.map(_work_local, range(w)):
                    all_lits.extend(chunk)
            elapsed = max(time.perf_counter() - tw0, 1e-6)
            st = _stats_ms(all_lits)
            st["ops_per_sec"] = round(len(all_lits) / elapsed, 1)
            local_sat[f"workers_{w}"] = st

        # 3B. Contended SQLite WAL BudgetLedgerV2 reserve+settle across 1/8/32 workers
        # Uses an explicit coordinator lock for thread-level contention on single-coordinator SQLite,
        # recording effective pragmas, exact error classes, and post-run balance conservation.
        import threading as _threading
        db_sat: Dict[str, Any] = {}
        for w in levels:
            db_path = os.path.join(os.path.realpath(td), f"sat_w{w}.db")
            ledger = BudgetLedgerV2(db_path, single_coordinator=True)
            ledger.configure_scope("org", "acme", 500_000_000)
            coord_lock = _threading.Lock()

            def _work_db(worker_id: int) -> Tuple[List[float], Dict[str, int]]:
                lits: List[float] = []
                err_counts: Dict[str, int] = {}
                for j in range(ops_per_worker):
                    t0 = time.perf_counter()
                    try:
                        with coord_lock:
                            r = ledger.reserve({"org": "acme"}, 100, idempotency_key=f"w{worker_id}_j{j}")
                            ledger.mark_dispatched(r.reservation_id, audit_intent={"op": "sat"})
                            ledger.settle(r.reservation_id, 50)
                        lits.append((time.perf_counter() - t0) * 1000.0)
                    except Exception as exc:
                        key = f"{type(exc).__name__}:{getattr(exc, 'code', '')}"
                        err_counts[key] = err_counts.get(key, 0) + 1
                return lits, err_counts

            tw0 = time.perf_counter()
            all_lits = []
            merged_errs: Dict[str, int] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=w) as pool:
                for chunk, ec in pool.map(_work_db, range(w)):
                    all_lits.extend(chunk)
                    for k, v in ec.items():
                        merged_errs[k] = merged_errs.get(k, 0) + v
            elapsed = max(time.perf_counter() - tw0, 1e-6)
            bal = ledger.get_scope_balance("org", "acme")
            jm = str(getattr(ledger, "_wal_mode", "WAL")).upper()
            sm = "FULL"
            w_conn = getattr(getattr(ledger, "_local", None), "conn", None)
            if w_conn is not None:
                jm = str(w_conn.execute("PRAGMA journal_mode;").fetchone()[0]).upper()
                sm = str(w_conn.execute("PRAGMA synchronous;").fetchone()[0])
            ledger.close()
            total_errs = sum(merged_errs.values())
            expected_committed = len(all_lits) * 50
            conserved = (
                bal["committed_micro_usd"] == expected_committed
                and bal["reserved_micro_usd"] == 0
            )
            st = _stats_ms(all_lits)
            st["attempted"] = w * ops_per_worker
            st["ops_per_sec"] = round(len(all_lits) / elapsed, 1)
            st["errors"] = total_errs
            st["error_classes"] = merged_errs
            st["conserved"] = conserved
            st["journal_mode"] = jm
            st["synchronous"] = sm
            db_sat[f"workers_{w}"] = st

        results["local_enforcement"] = local_sat
        results["sqlite_wal_budget_3tx"] = db_sat
        return results
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _make_pg_conn_factory(postgres_dsn: str):
    import importlib
    for mod_name, paramstyle in (("psycopg", "%s"), ("psycopg2", "%s")):
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        def _connect(_m=mod, _dsn=postgres_dsn):
            return _m.connect(_dsn)
        return _connect, paramstyle
    raise RuntimeError("Neither psycopg nor psycopg2 is installed for --postgres-dsn")


def bench_tier3_postgres_pool(postgres_dsn: str, workers_list: List[int] | None = None, ops_per_worker: int = 25) -> Dict[str, Any]:
    from zerostack import PostgresBudgetBackend
    levels = workers_list or [1, 8, 32, 64]
    conn_factory, paramstyle = _make_pg_conn_factory(postgres_dsn)
    pg_sat: Dict[str, Any] = {}
    import uuid as _uuid
    for w in levels:
        scope_id = f"sla_pg_w{w}_{_uuid.uuid4().hex[:8]}"
        pg_backend = PostgresBudgetBackend(conn_factory, paramstyle=paramstyle, pool_max_size=32)
        ledger = BudgetLedgerV2(pg_backend=pg_backend)
        ledger.configure_scope("org", scope_id, 500_000_000)

        def _work_pg(worker_id: int) -> Tuple[List[float], Dict[str, int]]:
            lits: List[float] = []
            errs: Dict[str, int] = {}
            for j in range(ops_per_worker):
                t0 = time.perf_counter()
                try:
                    r = ledger.reserve({"org": scope_id}, 100, idempotency_key=f"{scope_id}_w{worker_id}_j{j}")
                    ledger.mark_dispatched(r.reservation_id, audit_intent={"op": "pg_sat"})
                    ledger.settle(r.reservation_id, 50)
                    lits.append((time.perf_counter() - t0) * 1000.0)
                except Exception as exc:
                    key = f"{type(exc).__name__}:{getattr(exc, 'code', '')}"
                    errs[key] = errs.get(key, 0) + 1
            return lits, errs

        tw0 = time.perf_counter()
        all_lits: List[float] = []
        merged_errs: Dict[str, int] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=w) as pool:
            for chunk, ec in pool.map(_work_pg, range(w)):
                all_lits.extend(chunk)
                for k, v in ec.items():
                    merged_errs[k] = merged_errs.get(k, 0) + v
        elapsed = max(time.perf_counter() - tw0, 1e-6)
        bal = ledger.get_scope_balance("org", scope_id)
        pool_obj = getattr(pg_backend, "_pool", None)
        pool_size = pool_obj.qsize() if pool_obj is not None else -1
        pool_stats = pg_backend.get_pool_stats() if hasattr(pg_backend, "get_pool_stats") else {}
        ledger.close()
        total_errs = sum(merged_errs.values())
        conserved = (bal["committed_micro_usd"] == len(all_lits) * 50 and bal["reserved_micro_usd"] == 0)
        st = _stats_ms(all_lits)
        st["attempted"] = w * ops_per_worker
        st["ops_per_sec"] = round(len(all_lits) / elapsed, 1)
        st["errors"] = total_errs
        st["error_classes"] = merged_errs
        st["conserved"] = conserved
        st["idle_pool_connections_returned"] = pool_size
        st["pool_stats"] = pool_stats
        pg_sat[f"workers_{w}"] = st

    # Multi-instance contention: 2 independent PostgresBudgetBackend pools (pool_max_size=16 each)
    # contending against the exact same org scope row, plus explicit POOL_TIMEOUT saturation & recovery!
    multi_inst_scope = f"sla_pg_multi_{int(time.time()*1000)}"
    be_a = PostgresBudgetBackend(conn_factory, paramstyle=paramstyle, pool_max_size=16)
    be_b = PostgresBudgetBackend(conn_factory, paramstyle=paramstyle, pool_max_size=16)
    led_a = BudgetLedgerV2(pg_backend=be_a)
    led_b = BudgetLedgerV2(pg_backend=be_b)
    led_a.configure_scope("org", multi_inst_scope, 500_000_000)
    try:
        def _work_multi(idx: int) -> Tuple[List[float], Dict[str, int]]:
            led = led_a if (idx % 2 == 0) else led_b
            lits: List[float] = []
            errs: Dict[str, int] = {}
            for j in range(12):
                t0_m = time.perf_counter()
                try:
                    rr = led.reserve(
                        {"org": multi_inst_scope},
                        50,
                        idempotency_key=f"{multi_inst_scope}_w{idx}_j{j}",
                    )
                    if rr.reservation_id:
                        led.mark_dispatched(rr.reservation_id, audit_intent={"op": "pg_multi"})
                        led.settle(rr.reservation_id, 50)
                        lits.append((time.perf_counter() - t0_m) * 1000.0)
                    else:
                        errs["EMPTY_RESERVATION_ID"] = errs.get("EMPTY_RESERVATION_ID", 0) + 1
                except Exception as exc:
                    key = f"{type(exc).__name__}:{getattr(exc, 'code', '')}"
                    errs[key] = errs.get(key, 0) + 1
            return lits, errs

        tm0 = time.perf_counter()
        all_multi_lits: List[float] = []
        merged_multi_errs: Dict[str, int] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            for l_chunk, e_map in ex.map(_work_multi, range(16)):
                all_multi_lits.extend(l_chunk)
                for k, v in e_map.items():
                    merged_multi_errs[k] = merged_multi_errs.get(k, 0) + v
        m_el = max(time.perf_counter() - tm0, 1e-6)
        total_ok = len(all_multi_lits)
        total_err = sum(merged_multi_errs.values())
        mbal = led_a.get_scope_balance("org", multi_inst_scope)
        m_conserved = (mbal["committed_micro_usd"] == total_ok * 50 and mbal["reserved_micro_usd"] == 0)
        mst = _stats_ms(all_multi_lits)
        mst["attempted"] = 16 * 12
        mst["ops_per_sec"] = round(total_ok / m_el, 1)
        mst["errors"] = total_err
        mst["error_classes"] = merged_multi_errs
        mst["conserved"] = m_conserved
        mst["pool_a_stats"] = be_a.get_pool_stats()
        mst["pool_b_stats"] = be_b.get_pool_stats()
        pg_sat["multi_instance_2x16"] = mst
    finally:
        led_a.close()
        led_b.close()

    # Explicit POOL_TIMEOUT saturation & clean recovery verification (pool_max_size=2, timeout=0.05s)
    be_sat = PostgresBudgetBackend(conn_factory, paramstyle=paramstyle, pool_max_size=2, acquire_timeout_s=0.05)
    c1 = be_sat._acquire_conn()
    c2 = be_sat._acquire_conn()
    timeout_triggered = False
    try:
        be_sat._acquire_conn()
    except Exception as exc:
        timeout_triggered = "POOL_TIMEOUT" in str(exc)
    be_sat._release_conn(c1)
    be_sat._release_conn(c2)
    c3 = be_sat._acquire_conn()
    be_sat._release_conn(c3)
    sat_stats = be_sat.get_pool_stats()
    be_sat.close()
    pg_sat["pool_timeout_recovery"] = {
        "n": 1,
        "attempted": 1,
        "errors": 0 if (timeout_triggered and sat_stats.get("active_connections") == 0) else 1,
        "conserved": bool(timeout_triggered and sat_stats.get("active_connections") == 0),
        "timeout_triggered": timeout_triggered,
        "pool_stats": sat_stats,
    }
    return pg_sat


def bench_tier4_live_http_and_sse(iters: int = 120) -> Dict[str, Any]:
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import base64 as _b64, hashlib as _hl, hmac as _hm
    from zerostack import PrivateGatewayV2Server
    from zerostack.gateway_runner import build_gateway_from_config_dir
    from zerostack.init_scaffold import scaffold_level

    def _b64u(_d: bytes) -> str:
        return _b64.urlsafe_b64encode(_d).rstrip(b"=").decode("ascii")

    def _mint_hs256(_sec: bytes, _claims: dict) -> str:
        _h = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
        _p = _b64u(json.dumps(_claims, separators=(",", ":")).encode())
        _s = _b64u(_hm.new(_sec, f"{_h}.{_p}".encode("ascii"), _hl.sha256).digest())
        return f"{_h}.{_p}.{_s}"

    class _FastUpstream(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln)
            body = json.loads(raw)
            if body.get("stream") is True:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                c1 = b'data: {"id":"sla","choices":[{"delta":{"content":"HELLO"}}]}\n\n'
                c2 = b"data: [DONE]\n\n"
                self.wfile.write(f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n")
                self.wfile.flush()
                self.wfile.write(f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return
            out = json.dumps({
                "id": "cmpl_sla",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    class _BurstUpstreamServer(ThreadingHTTPServer):
        request_queue_size = 128

    td = tempfile.mkdtemp(prefix="zs_sla_t4_")
    up = _BurstUpstreamServer(("127.0.0.1", 0), _FastUpstream)
    up_port = up.server_address[1]
    threading.Thread(target=up.serve_forever, daemon=True).start()
    try:
        cfg_dir = Path(td) / "cfg"
        scaffold_level(cfg_dir, 1)
        ret_p = cfg_dir / "retention_policy.json"
        ret_data = json.loads(ret_p.read_text(encoding="utf-8"))
        now_ms = int(time.time() * 1000)
        for r in ret_data["routes"]:
            r["verified_at_ms"] = now_ms - 1000
            r["expires_at_ms"] = now_ms + 3600_000
            r["upstream_url"] = f"http://127.0.0.1:{up_port}{r['endpoint']}"
        ret_p.write_text(json.dumps(ret_data), encoding="utf-8")
        (cfg_dir / "egress_policy.json").write_text(json.dumps({
            "schema_version": 1,
            "rules": [{"allowed_hosts": ["127.0.0.1"], "allowed_ports": [up_port], "allowed_cidrs": ["127.0.0.0/8"], "allow_http_plaintext": True}],
        }), encoding="utf-8")
        secret = "sla-t4-internal-hs256-secret-0123456789abcdef"
        env = {
            "OPENAI_ACCOUNT_ID": "acct-sla",
            "ANTHROPIC_ACCOUNT_ID": "acct-anth-sla",
            "ZDR_ATTESTATION_REF": "zdr-sla",
            "APPROVED_PROVIDER_CIDR": "127.0.0.0/8",
            "OPENAI_API_KEY": "sk-sla-placeholder",
            "ANTHROPIC_API_KEY": "sk-ant-sla-placeholder",
            "TENANT_ID": "tenant-sla",
            "ZEROMCP_AUTH_SECRET": secret,
        }
        now_s = int(time.time())
        tok = _mint_hs256(
            secret.encode("utf-8"),
            {
                "iss": "https://zeromcp.local",
                "aud": "zeromcp-runtime",
                "sub": "user:tenant-sla:bench",
                "tenant_id": "tenant-sla",
                "token_purpose": "gateway_call",
                "exp": now_s + 3600,
                "iat": now_s,
            },
        )
        disp, val = build_gateway_from_config_dir(cfg_dir, env=env, host="localhost", port=0, budget_db=str(Path(td) / "b.db"))
        assert disp is not None, val.errors
        srv = PrivateGatewayV2Server(disp, host="localhost", port=0)
        srv.start()
        try:
            hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"}
            req_body = json.dumps({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "SSN 123-45-6789"}]})
            sse_body = json.dumps({"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "SSN 123-45-6789"}]})
            for _ in range(10):
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/chat/completions", body=req_body, headers=hdrs)
                r = c.getresponse(); r.read(); c.close()

            http_lits: List[float] = []
            for _ in range(iters):
                t0 = time.perf_counter()
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/chat/completions", body=req_body, headers=hdrs)
                r = c.getresponse(); r.read(); c.close()
                if r.status == 200:
                    http_lits.append((time.perf_counter() - t0) * 1000.0)

            sse_n = max(120, iters // 2)
            ttft_lits: List[float] = []
            for _ in range(sse_n):
                t0 = time.perf_counter()
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/chat/completions", body=sse_body, headers=hdrs)
                r = c.getresponse()
                _ = r.readline()
                ttft_ms = (time.perf_counter() - t0) * 1000.0
                _ = r.read()
                c.close()
                if r.status == 200:
                    ttft_lits.append(ttft_ms)

            # Multi-concurrency HTTP POST (workers = 1, 8, 32)
            conc_results: Dict[str, Any] = {}
            for cw in (1, 8, 32):
                per_w = 100 if cw == 1 else (15 if cw == 8 else 10)
                def _http_w(_idx: int, _n: int = per_w) -> List[float]:
                    out: List[float] = []
                    for _ in range(_n):
                        t0_c = time.perf_counter()
                        cc = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
                        try:
                            cc.request("POST", "/v1/chat/completions", body=req_body, headers=hdrs)
                            rr = cc.getresponse()
                            rr.read()
                            if rr.status == 200:
                                out.append((time.perf_counter() - t0_c) * 1000.0)
                        finally:
                            cc.close()
                    return out
                c_lits: List[float] = []
                tc0 = time.perf_counter()
                with concurrent.futures.ThreadPoolExecutor(max_workers=cw) as ex:
                    for ch in ex.map(_http_w, range(cw)):
                        c_lits.extend(ch)
                c_el = max(time.perf_counter() - tc0, 1e-6)
                cst = _stats_ms(c_lits)
                cst["attempted"] = cw * per_w
                cst["ops_per_sec"] = round(len(c_lits) / c_el, 1)
                conc_results[f"http_workers_{cw}"] = cst

            # Multi-concurrency authenticated chunked SSE (workers = 1, 8, 32)
            conc_sse: Dict[str, Any] = {}
            for sw in (1, 8, 32):
                per_sw = 20 if sw == 1 else (8 if sw == 8 else 5)
                def _sse_w(_idx: int, _n: int = per_sw) -> Tuple[List[float], List[float], int]:
                    ttfts: List[float] = []
                    durs: List[float] = []
                    errs = 0
                    for _ in range(_n):
                        t0_s = time.perf_counter()
                        sc = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
                        try:
                            sc.request("POST", "/v1/chat/completions", body=sse_body, headers=hdrs)
                            sr = sc.getresponse()
                            first = sr.readline()
                            ttft_s = (time.perf_counter() - t0_s) * 1000.0
                            sr.read()
                            dur_s = (time.perf_counter() - t0_s) * 1000.0
                            if sr.status == 200 and first:
                                ttfts.append(ttft_s)
                                durs.append(dur_s)
                            else:
                                errs += 1
                        except Exception:
                            errs += 1
                        finally:
                            sc.close()
                    return ttfts, durs, errs

                s_ttfts: List[float] = []
                s_durs: List[float] = []
                s_errs = 0
                ts0 = time.perf_counter()
                with concurrent.futures.ThreadPoolExecutor(max_workers=sw) as ex:
                    for t_ch, d_ch, e_c in ex.map(_sse_w, range(sw)):
                        s_ttfts.extend(t_ch)
                        s_durs.extend(d_ch)
                        s_errs += e_c
                s_el = max(time.perf_counter() - ts0, 1e-6)
                sst = _stats_ms(s_ttfts)
                dst = _stats_ms(s_durs)
                sst["duration_p50_ms"] = dst["p50_ms"]
                sst["duration_p95_ms"] = dst["p95_ms"]
                sst["attempted"] = sw * per_sw
                sst["errors"] = s_errs
                sst["streams_per_sec"] = round(len(s_ttfts) / s_el, 1)
                conc_sse[f"sse_workers_{sw}"] = sst

            # Mid-stream client disconnect cleanup check (must not leak server or crash)
            disc_c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            disc_c.request("POST", "/v1/chat/completions", body=sse_body, headers=hdrs)
            disc_r = disc_c.getresponse()
            _ = disc_r.readline()
            disc_c.close()
            # Server remains healthy immediately after abrupt disconnect
            hc = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            hc.request("GET", "/health")
            hr = hc.getresponse(); hr.read(); hc.close()
            disconnect_cleanup_ok = (hr.status == 200)

            return {
                "http_post_roundtrip": _stats_ms(http_lits),
                "chunked_sse_ttft": _stats_ms(ttft_lits),
                "concurrent_http": conc_results,
                "concurrent_sse": conc_sse,
                "disconnect_cleanup_ok": disconnect_cleanup_ok,
                "passed": (
                    len(http_lits) == iters
                    and len(ttft_lits) == sse_n
                    and disconnect_cleanup_ok
                    and all(v["n"] == v["attempted"] for v in conc_results.values())
                    and all(v["errors"] == 0 for v in conc_sse.values())
                ),
            }
        finally:
            srv.stop()
            getattr(disp, "_ledger").close()
    finally:
        up.shutdown()
        up.server_close()
        shutil.rmtree(td, ignore_errors=True)


def render_markdown(receipt: Dict[str, Any]) -> str:
    t1 = receipt["tier1_v11_composite"]
    t2l = receipt["tier2_v20_split"]["local_enforcement"]
    t2p = receipt["tier2_v20_split"]["persistent_sqlite_full_fsync"]
    t3l = receipt["tier3_concurrency"]["local_enforcement"]
    t3d = receipt["tier3_concurrency"]["sqlite_wal_budget_3tx"]
    t3pg = receipt["tier3_concurrency"].get("postgres_pool_budget_3tx")
    t4 = receipt.get("tier4_live_http_sse")
    meta = receipt["metadata"]
    lines = [
        f"# ZeroStack v{receipt.get('zerostack_version', '2.1.0')} — 4-Tier Enterprise SLA Benchmark Report",
        "",
        f"- **Generated (UTC):** `{meta['timestamp_utc']}`",
        f"- **Git Commit:** `{meta.get('git_sha', 'unknown')}` (`dirty={meta.get('git_dirty')}`) | **Host:** `{meta['platform']}` | Python `{meta['python_version']}` | SQLite `{meta['sqlite_version']}` | CPUs: `{meta['cpu_count']}`",
        "- **Runtime Dependencies:** `0` (100% Python Standard Library core; optional `psycopg` for PostgreSQL)",
        "",
        "## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)",
        "",
        "| Metric | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
        f"| Composite 6-Engine Turn (500 tools) | {t1['n']} | {t1['p50_ms']:.3f} | {t1['p90_ms']:.3f} | {t1['p95_ms']:.3f} | {t1['p99_ms']:.3f} | {t1['max_ms']:.3f} | {'PASS' if t1['sla_passed'] else 'FAIL'} |",
        "",
        "## Tier 2 — Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)",
        "",
        "| Operation | Category | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
        f"| `validate_readonly_sql` | Local (in-memory) | {t2l['sql_readonly_validate']['n']} | {t2l['sql_readonly_validate']['p50_ms']:.4f} | {t2l['sql_readonly_validate']['p90_ms']:.4f} | {t2l['sql_readonly_validate']['p95_ms']:.4f} | {t2l['sql_readonly_validate']['p99_ms']:.4f} |",
        f"| `KillswitchClient.check` | Local (in-memory) | {t2l['killswitch_lease_check']['n']} | {t2l['killswitch_lease_check']['p50_ms']:.4f} | {t2l['killswitch_lease_check']['p90_ms']:.4f} | {t2l['killswitch_lease_check']['p95_ms']:.4f} | {t2l['killswitch_lease_check']['p99_ms']:.4f} |",
        f"| `verify_webhook_signature` | Local (in-memory) | {t2l['webhook_hmac_verify']['n']} | {t2l['webhook_hmac_verify']['p50_ms']:.4f} | {t2l['webhook_hmac_verify']['p90_ms']:.4f} | {t2l['webhook_hmac_verify']['p95_ms']:.4f} | {t2l['webhook_hmac_verify']['p99_ms']:.4f} |",
        f"| `ThreeRepMasker.mask` | Local (in-memory) | {t2l['zeroleak_3rep_mask']['n']} | {t2l['zeroleak_3rep_mask']['p50_ms']:.4f} | {t2l['zeroleak_3rep_mask']['p90_ms']:.4f} | {t2l['zeroleak_3rep_mask']['p95_ms']:.4f} | {t2l['zeroleak_3rep_mask']['p99_ms']:.4f} |",
        f"| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | {t2p['budget_reserve_dispatch_settle_3tx']['n']} | {t2p['budget_reserve_dispatch_settle_3tx']['p50_ms']:.3f} | {t2p['budget_reserve_dispatch_settle_3tx']['p90_ms']:.3f} | {t2p['budget_reserve_dispatch_settle_3tx']['p95_ms']:.3f} | {t2p['budget_reserve_dispatch_settle_3tx']['p99_ms']:.3f} |",
        f"| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | {t2p['paired_audit_outbox_append_1tx']['n']} | {t2p['paired_audit_outbox_append_1tx']['p50_ms']:.3f} | {t2p['paired_audit_outbox_append_1tx']['p90_ms']:.3f} | {t2p['paired_audit_outbox_append_1tx']['p95_ms']:.3f} | {t2p['paired_audit_outbox_append_1tx']['p99_ms']:.3f} |",
        "",
        "## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` SQLite; `1 / 8 / 32 / 64` Postgres)",
        "",
        "| Workload | Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for w in (1, 8, 32):
        k = f"workers_{w}"
        if k in t3l:
            s = t3l[k]
            lines.append(f"| Local Enforcement (SQL+KS) | {w} | {s['n']} | {s['p50_ms']:.4f} | {s['p90_ms']:.4f} | {s['p95_ms']:.4f} | {s['p99_ms']:.4f} | {s['ops_per_sec']:.1f} | 0 |")
    for w in (1, 8, 32):
        k = f"workers_{w}"
        if k in t3d:
            s = t3d[k]
            lines.append(f"| SQLite WAL Budget (3 TX/op, coord) | {w} | {s['n']} | {s['p50_ms']:.3f} | {s['p90_ms']:.3f} | {s['p95_ms']:.3f} | {s['p99_ms']:.3f} | {s['ops_per_sec']:.1f} | {s['errors']} |")
    def _f3(v: Any) -> str:
        return f"{v:.3f}" if isinstance(v, (int, float)) else "-"

    if t3pg:
        for w in (1, 8, 32, 64):
            k = f"workers_{w}"
            if k in t3pg:
                s = t3pg[k]
                lines.append(f"| Pooled PostgreSQL Budget (3 TX/op) | {w} | {s['n']} | {_f3(s['p50_ms'])} | {_f3(s['p90_ms'])} | {_f3(s['p95_ms'])} | {_f3(s['p99_ms'])} | {s['ops_per_sec']:.1f} | {s['errors']} |")
        if "multi_instance_2x16" in t3pg:
            m = t3pg["multi_instance_2x16"]
            lines.append(f"| Pooled PG Multi-Instance (2×16 pools) | 16 | {m['n']} | {_f3(m['p50_ms'])} | {_f3(m['p90_ms'])} | {_f3(m['p95_ms'])} | {_f3(m['p99_ms'])} | {m['ops_per_sec']:.1f} | {m['errors']} |")
        if "pool_timeout_recovery" in t3pg:
            pt = t3pg["pool_timeout_recovery"]
            lines.append(f"| PG `POOL_TIMEOUT` Saturation & Recovery | 2 | {pt['n']} | - | - | - | - | - | {pt['errors']} |")
    if t4:
        hp = t4["http_post_roundtrip"]
        ss = t4["chunked_sse_ttft"]
        lines.extend([
            "",
            "## Tier 4 — Live Loopback HTTP Gateway & Incremental Chunked SSE TTFT",
            "",
            "| Operation | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Max (ms) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            f"| Authenticated `POST /v1/chat/completions` (auth+mask+budget+unmask) | {hp['n']} | {hp['p50_ms']:.3f} | {hp['p90_ms']:.3f} | {hp['p95_ms']:.3f} | {hp['p99_ms']:.3f} | {hp['max_ms']:.3f} |",
            f"| Streaming Chunked SSE TTFT (first chunk received) | {ss['n']} | {ss['p50_ms']:.3f} | {ss['p90_ms']:.3f} | {ss['p95_ms']:.3f} | {ss['p99_ms']:.3f} | {ss['max_ms']:.3f} |",
        ])
        conc = t4.get("concurrent_http") or {}
        if conc:
            lines.extend([
                "",
                "### Tier 4 Concurrent HTTP POST Capacity",
                "",
                "| Workers | N | p50 (ms) | p90 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |",
                "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ])
            for cw in (1, 8, 32):
                ck = f"http_workers_{cw}"
                if ck in conc:
                    cs = conc[ck]
                    lines.append(f"| {cw} | {cs['n']} | {cs['p50_ms']:.3f} | {cs['p90_ms']:.3f} | {cs['p95_ms']:.3f} | {cs['p99_ms']:.3f} | {cs['ops_per_sec']:.1f} |")
        conc_sse = t4.get("concurrent_sse") or {}
        if conc_sse:
            lines.extend([
                "",
                "### Tier 4 Concurrent Authenticated Chunked SSE Capacity",
                "",
                "| Workers | N | TTFT p50 (ms) | TTFT p95 (ms) | TTFT p99 (ms) | Dur p50 (ms) | Streams/s | Errors |",
                "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ])
            for sw in (1, 8, 32):
                sk = f"sse_workers_{sw}"
                if sk in conc_sse:
                    ss_w = conc_sse[sk]
                    lines.append(f"| {sw} | {ss_w['n']} | {ss_w['p50_ms']:.3f} | {ss_w['p95_ms']:.3f} | {ss_w['p99_ms']:.3f} | {ss_w['duration_p50_ms']:.3f} | {ss_w['streams_per_sec']:.1f} | {ss_w['errors']} |")
    lines.extend([
        "",
        "> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL) and live loopback HTTP/SSE framing. Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend(..., pool_max_size=32)`.",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroStack v2.1.0 4-Tier Enterprise SLA Benchmarks")
    parser.add_argument("--tier1-iters", type=int, default=400)
    parser.add_argument("--local-iters", type=int, default=1000)
    parser.add_argument("--tx-iters", type=int, default=100)
    parser.add_argument("--ops-per-worker", type=int, default=32)
    parser.add_argument("--http-iters", type=int, default=200)
    parser.add_argument("--postgres-dsn", default=None)
    parser.add_argument("--out-json", default=str(BENCH_DIR / "v2_sla_receipt.json"))
    parser.add_argument("--out-md", default=str(BENCH_DIR / "V2_SLA_BENCHMARK_REPORT.md"))
    args = parser.parse_args()

    t1 = bench_tier1_v11_composite(args.tier1_iters)
    t2 = bench_tier2_v20_split(args.local_iters, args.tx_iters)
    t3 = bench_tier3_concurrency([1, 8, 32], args.ops_per_worker)
    pg_ok = True
    if args.postgres_dsn:
        pg_sat = bench_tier3_postgres_pool(args.postgres_dsn, [1, 8, 32, 64], args.ops_per_worker)
        t3["postgres_pool_budget_3tx"] = pg_sat
        pg_ok = all(s["errors"] == 0 and s["conserved"] and s["n"] == s["attempted"] for s in pg_sat.values())
    t4 = bench_tier4_live_http_and_sse(args.http_iters)
    t3_ok = all(
        s["errors"] == 0 and s["conserved"] and s["n"] == s["attempted"]
        for s in t3["sqlite_wal_budget_3tx"].values()
    ) and pg_ok
    git_sha = os.environ.get("ZEROSTACK_GIT_SHA", "").strip()
    env_dirty = os.environ.get("ZEROSTACK_GIT_DIRTY", "").strip().lower()
    git_dirty: Optional[bool] = (
        True if env_dirty == "true" else (False if env_dirty == "false" else None)
    )
    submodule_shas: Dict[str, str] = {}
    env_subs = os.environ.get("ZEROSTACK_SUBMODULE_SHAS", "").strip()
    if env_subs:
        try:
            parsed = json.loads(env_subs)
            if isinstance(parsed, dict):
                submodule_shas = {str(k): str(v) for k, v in parsed.items()}
        except Exception:
            pass
    try:
        import subprocess as _sp
        if not git_sha:
            r = _sp.run(["git", "-C", str(SUITE_ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                git_sha = r.stdout.strip()
        if git_dirty is None:
            ds = _sp.run(["git", "-C", str(SUITE_ROOT), "status", "--porcelain"], capture_output=True, text=True, timeout=5)
            if ds.returncode == 0:
                git_dirty = bool(ds.stdout.strip())
        if not submodule_shas:
            sm = _sp.run(["git", "-C", str(SUITE_ROOT), "submodule", "status"], capture_output=True, text=True, timeout=5)
            if sm.returncode == 0:
                for line in sm.stdout.splitlines():
                    parts = line.strip().lstrip("+-U").split()
                    if len(parts) >= 2:
                        submodule_shas[parts[1]] = parts[0][:12]
    except Exception:
        pass
    receipt = {
        "schema_version": 2,
        "zerostack_version": "2.1.0",
        "metadata": {
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "git_sha": git_sha or "workspace",
            "git_dirty": git_dirty,
            "submodule_shas": submodule_shas,
            "platform": f"{platform.system()} {platform.machine()}",
            "python_version": platform.python_version(),
            "sqlite_version": sqlite3.sqlite_version,
            "cpu_count": os.cpu_count() or 1,
            "postgres_enabled": bool(args.postgres_dsn),
        },
        "tier1_v11_composite": t1,
        "tier2_v20_split": t2,
        "tier3_concurrency": t3,
        "tier4_live_http_sse": t4,
        "tier3_ok": t3_ok,
        "tier4_ok": bool(t4["passed"]),
        "overall_passed": bool(t1["sla_passed"] and t3_ok and t4["passed"]),
    }

    Path(args.out_json).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    Path(args.out_md).write_text(render_markdown(receipt), encoding="utf-8")
    print(json.dumps({
        "tier1_p50_ms": t1["p50_ms"],
        "tier1_p90_ms": t1["p90_ms"],
        "tier1_p95_ms": t1["p95_ms"],
        "tier1_sla_passed": t1["sla_passed"],
        "tier2_sql_p50_ms": t2["local_enforcement"]["sql_readonly_validate"]["p50_ms"],
        "tier2_budget_3tx_p50_ms": t2["persistent_sqlite_full_fsync"]["budget_reserve_dispatch_settle_3tx"]["p50_ms"],
        "tier2_outbox_1tx_p50_ms": t2["persistent_sqlite_full_fsync"]["paired_audit_outbox_append_1tx"]["p50_ms"],
        "tier3_local_w32_ops_s": t3["local_enforcement"]["workers_32"]["ops_per_sec"],
        "tier3_db_w8_ops_s": t3["sqlite_wal_budget_3tx"]["workers_8"]["ops_per_sec"],
        "tier4_http_p50_ms": t4["http_post_roundtrip"]["p50_ms"],
        "tier4_sse_ttft_p50_ms": t4["chunked_sse_ttft"]["p50_ms"],
        "postgres_enabled": bool(args.postgres_dsn),
        "overall_passed": receipt["overall_passed"],
        "out_json": args.out_json,
        "out_md": args.out_md,
    }, indent=2))
    return 0 if receipt["overall_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
