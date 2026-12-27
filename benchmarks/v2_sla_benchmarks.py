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
        return {"n": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None}
    return {
        "n": len(vals_ms),
        "p50_ms": _pct(vals_ms, 0.50),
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


def render_markdown(receipt: Dict[str, Any]) -> str:
    t1 = receipt["tier1_v11_composite"]
    t2l = receipt["tier2_v20_split"]["local_enforcement"]
    t2p = receipt["tier2_v20_split"]["persistent_sqlite_full_fsync"]
    t3l = receipt["tier3_concurrency"]["local_enforcement"]
    t3d = receipt["tier3_concurrency"]["sqlite_wal_budget_3tx"]
    meta = receipt["metadata"]
    lines = [
        "# ZeroStack v2.0.0 — 3-Tier Enterprise SLA Benchmark Report",
        "",
        f"- **Generated (UTC):** `{meta['timestamp_utc']}`",
        f"- **Host:** `{meta['platform']}` | Python `{meta['python_version']}` | SQLite `{meta['sqlite_version']}` | CPUs: `{meta['cpu_count']}`",
        "- **Runtime Dependencies:** `0` (100% Python Standard Library)",
        "",
        "## Tier 1 — v1.1 Composite 6-Engine Pipeline (SLA: p95 < 5.0 ms)",
        "",
        "| Metric | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | SLA |",
        "| :--- | ---: | ---: | ---: | ---: | :---: |",
        f"| Composite 6-Engine Turn (500 tools) | {t1['p50_ms']:.3f} | {t1['p95_ms']:.3f} | {t1['p99_ms']:.3f} | {t1['max_ms']:.3f} | {'PASS' if t1['sla_passed'] else 'FAIL'} |",
        "",
        "## Tier 2 — v2.0 Local Enforcement vs. Persistent SQLite (`synchronous=FULL`)",
        "",
        "| Operation | Category | p50 (ms) | p95 (ms) | p99 (ms) |",
        "| :--- | :--- | ---: | ---: | ---: |",
        f"| `validate_readonly_sql` | Local (in-memory) | {t2l['sql_readonly_validate']['p50_ms']:.4f} | {t2l['sql_readonly_validate']['p95_ms']:.4f} | {t2l['sql_readonly_validate']['p99_ms']:.4f} |",
        f"| `KillswitchClient.check` | Local (in-memory) | {t2l['killswitch_lease_check']['p50_ms']:.4f} | {t2l['killswitch_lease_check']['p95_ms']:.4f} | {t2l['killswitch_lease_check']['p99_ms']:.4f} |",
        f"| `verify_webhook_signature` | Local (in-memory) | {t2l['webhook_hmac_verify']['p50_ms']:.4f} | {t2l['webhook_hmac_verify']['p95_ms']:.4f} | {t2l['webhook_hmac_verify']['p99_ms']:.4f} |",
        f"| `ThreeRepMasker.mask` | Local (in-memory) | {t2l['zeroleak_3rep_mask']['p50_ms']:.4f} | {t2l['zeroleak_3rep_mask']['p95_ms']:.4f} | {t2l['zeroleak_3rep_mask']['p99_ms']:.4f} |",
        f"| `BudgetLedgerV2` reserve+dispatch+settle (3 fsync TX) | Disk (`FULL`) | {t2p['budget_reserve_dispatch_settle_3tx']['p50_ms']:.3f} | {t2p['budget_reserve_dispatch_settle_3tx']['p95_ms']:.3f} | {t2p['budget_reserve_dispatch_settle_3tx']['p99_ms']:.3f} |",
        f"| `AuditOutboxV2.append_in_tx` (1 fsync TX) | Disk (`FULL`) | {t2p['paired_audit_outbox_append_1tx']['p50_ms']:.3f} | {t2p['paired_audit_outbox_append_1tx']['p95_ms']:.3f} | {t2p['paired_audit_outbox_append_1tx']['p99_ms']:.3f} |",
        "",
        "## Tier 3 — Multi-Worker Concurrency Saturation (`1 / 8 / 32` workers)",
        "",
        "| Workload | Workers | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Errors |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for w in (1, 8, 32):
        k = f"workers_{w}"
        if k in t3l:
            s = t3l[k]
            lines.append(f"| Local Enforcement (SQL+KS) | {w} | {s['p50_ms']:.4f} | {s['p95_ms']:.4f} | {s['p99_ms']:.4f} | {s['ops_per_sec']:.1f} | 0 |")
    for w in (1, 8, 32):
        k = f"workers_{w}"
        if k in t3d:
            s = t3d[k]
            lines.append(f"| SQLite WAL Budget (3 TX/op, coord) | {w} | {s['p50_ms']:.3f} | {s['p95_ms']:.3f} | {s['p99_ms']:.3f} | {s['ops_per_sec']:.1f} | {s['errors']} |")
    lines.extend([
        "",
        "> **Methodology Note:** Local in-memory enforcement is reported separately from persistent disk `fsync` transaction latency (`synchronous=FULL` on WAL). Tier 3 SQLite saturation runs through an explicit single-coordinator lock matching the `single_coordinator=True` durability contract; contended multi-host enterprise workloads should run `PostgresBudgetBackend` rather than shared SQLite files.",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroStack v2.0 3-Tier Enterprise SLA Benchmarks")
    parser.add_argument("--tier1-iters", type=int, default=300)
    parser.add_argument("--local-iters", type=int, default=500)
    parser.add_argument("--tx-iters", type=int, default=80)
    parser.add_argument("--ops-per-worker", type=int, default=20)
    parser.add_argument("--out-json", default=str(BENCH_DIR / "v2_sla_receipt.json"))
    parser.add_argument("--out-md", default=str(BENCH_DIR / "V2_SLA_BENCHMARK_REPORT.md"))
    args = parser.parse_args()

    t1 = bench_tier1_v11_composite(args.tier1_iters)
    t2 = bench_tier2_v20_split(args.local_iters, args.tx_iters)
    t3 = bench_tier3_concurrency([1, 8, 32], args.ops_per_worker)
    t3_ok = all(
        s["errors"] == 0 and s["conserved"] and s["n"] == s["attempted"]
        for s in t3["sqlite_wal_budget_3tx"].values()
    )
    receipt = {
        "schema_version": 1,
        "zerostack_version": "2.0.0",
        "metadata": {
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "platform": f"{platform.system()} {platform.machine()}",
            "python_version": platform.python_version(),
            "sqlite_version": sqlite3.sqlite_version,
            "cpu_count": os.cpu_count() or 1,
        },
        "tier1_v11_composite": t1,
        "tier2_v20_split": t2,
        "tier3_concurrency": t3,
        "tier3_ok": t3_ok,
        "overall_passed": bool(t1["sla_passed"] and t3_ok),
    }

    Path(args.out_json).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    Path(args.out_md).write_text(render_markdown(receipt), encoding="utf-8")
    print(json.dumps({
        "tier1_p50_ms": t1["p50_ms"],
        "tier1_p95_ms": t1["p95_ms"],
        "tier1_sla_passed": t1["sla_passed"],
        "tier2_sql_p50_ms": t2["local_enforcement"]["sql_readonly_validate"]["p50_ms"],
        "tier2_budget_3tx_p50_ms": t2["persistent_sqlite_full_fsync"]["budget_reserve_dispatch_settle_3tx"]["p50_ms"],
        "tier2_outbox_1tx_p50_ms": t2["persistent_sqlite_full_fsync"]["paired_audit_outbox_append_1tx"]["p50_ms"],
        "tier3_local_w32_ops_s": t3["local_enforcement"]["workers_32"]["ops_per_sec"],
        "tier3_db_w8_ops_s": t3["sqlite_wal_budget_3tx"]["workers_8"]["ops_per_sec"],
        "out_json": args.out_json,
        "out_md": args.out_md,
    }, indent=2))
    return 0 if receipt["overall_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
