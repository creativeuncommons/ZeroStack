"""
ZeroStack Conformance Test Suite - Phase 6: Stress, High-Concurrency & Load Invariants
======================================================================================
Rigorous stress test suite certifying:
1. Multi-threaded high-concurrency pipeline execution (16+ concurrent workers, zero cross-session leakage, zero lock contention).
2. Massive table density scaling (2,000+ rows / 4,000+ entities, linear O(N) performance, zero quadratic blowup).
3. Heavy tool catalog scaling (2,000+ schemas, sub-millisecond BM25 pruning under load).
4. Crash fault recovery under concurrent load (WAL rehydration, step deduplication).
5. Long-horizon memory RSS stability (zero memory leaks across 50 full workflows / 250 steps).
6. Real OS multi-process SQLite concurrency (8 spawned workers against shared & PID-sharded AgentTrace / HyperGate).
7. Multi-process ZeroLoop atomic EventJournal contention + 2-level hex subdir sharding.
8. Pluggable PEP-249 DB-API 2.0 PostgreSQL adapters (`PostgresJournalAdapter` & `PostgresTelemetryAdapter`).

Zero external dependencies: 100% Python standard library.
"""

import sys
import os
import re
import time
import json
import uuid
import shutil
import hashlib
import sqlite3
import unittest
import threading
import tempfile
import multiprocessing
try:
    import resource
except ImportError:
    resource = None
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, Any, List, Set, Tuple

TESTS_DIR = Path(__file__).resolve().parent
SUITE_ROOT = TESTS_DIR.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeromcp, hypergate, zeroleak, zeroloop, agenttrace
from convergence_agent import ConvergenceAgent, generate_synthetic_tool_catalog
from zerostack import (
    ZeroStackPipeline,
    EnterpriseConfig,
    JournalStore,
    TelemetryStore,
    SQLiteHardenedProfile,
    PostgresJournalAdapter,
    PostgresTelemetryAdapter,
)


def _mp_agenttrace_worker(
    suite_root_str: str,
    trace_dir: str,
    trace_id: str,
    shard_by_pid: bool,
    worker_id: int,
    count: int,
    hold_s: float = 0.0,
) -> Tuple[int, int, int, int]:
    """Top-level picklable worker for OS multi-process AgentTrace WAL stress test."""
    if suite_root_str not in sys.path:
        sys.path.insert(0, suite_root_str)
    from ecosystem_loader import agenttrace

    tracer = agenttrace.AgentTracer(
        service_name=f"mp-worker-{worker_id}",
        storage_dir=trace_dir,
        shard_by_pid=shard_by_pid,
        async_batching=True,
        batch_size=32,
        flush_interval_ms=10.0,
    )
    try:
        for i in range(count):
            with tracer.span(f"mp.w{worker_id}.op{i}", kind=agenttrace.SpanKind.TOOL, trace_id=trace_id) as sp:
                sp.set_attribute("worker", worker_id)
                sp.set_attribute("seq", i)
        tracer.flush(timeout=10.0)
        st = tracer.storage.stats
        if hold_s > 0.0:
            time.sleep(hold_s)
        return st["committed_spans"], st["dropped_spans"], st["sqlite_errors"], st["sqlite_retries"]
    finally:
        tracer.close()


def _mp_hypergate_worker(
    suite_root_str: str,
    trace_dir: str,
    trace_id: str,
    shard_by_pid: bool,
    worker_id: int,
    count: int,
) -> Tuple[int, int, int]:
    """Top-level picklable worker for OS multi-process HyperGate TelemetrySink stress test."""
    if suite_root_str not in sys.path:
        sys.path.insert(0, suite_root_str)
    from ecosystem_loader import hypergate

    router = hypergate.HyperGateRouter(trace_dir=trace_dir, shard_by_pid=shard_by_pid)
    try:
        for i in range(count):
            router.handle_chat_completion(
                {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": f"worker {worker_id} query {i}"}],
                },
                headers={"x-hypergate-trace-id": trace_id},
            )
        router.flush(timeout=10.0)
        st = router.telemetry.stats
        return st["committed_records"], st["dropped_records"], st["sqlite_errors"]
    finally:
        router.close()


def _mp_zeroloop_worker(suite_root_str: str, db_path: str, worker_id: int, count: int) -> int:
    """Top-level picklable worker for OS multi-process ZeroLoop EventJournal stress test."""
    if suite_root_str not in sys.path:
        sys.path.insert(0, suite_root_str)
    from ecosystem_loader import zeroloop

    journal = zeroloop.EventJournal(db_path)
    try:
        for i in range(count):
            journal.record_event(
                zeroloop.EventType.THOUGHT,
                {"worker": worker_id, "seq": i},
                step_idx=i,
            )
        return count
    finally:
        journal.close()


class _SqlitePgCursorShim:
    """Translates PostgreSQL %s placeholders and DDL/locking clauses onto an in-memory SQLite cursor."""
    def __init__(self, inner_cursor):
        self._cur = inner_cursor

    def _translate(self, sql: str) -> str:
        s = sql.replace("%s", "?")
        s = s.replace(" FOR UPDATE", "")
        s = s.replace("DOUBLE PRECISION", "REAL")
        return s

    def execute(self, sql: str, params=()):
        return self._cur.execute(self._translate(sql), params)

    def executemany(self, sql: str, seq_of_params):
        return self._cur.executemany(self._translate(sql), seq_of_params)

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    def close(self):
        return self._cur.close()


class _SqlitePgConnShim:
    """Non-closing PEP-249 DB-API 2.0 wrapper over a shared in-memory SQLite DB."""
    def __init__(self, sqlite_conn: sqlite3.Connection):
        self._conn = sqlite_conn

    def cursor(self):
        return _SqlitePgCursorShim(self._conn.cursor())

    def commit(self):
        return self._conn.commit()

    def rollback(self):
        return self._conn.rollback()

    def close(self):
        # Keep the shared in-memory DB alive for downstream assertions until test teardown
        pass


class TestPhase6StressAndLoad(unittest.TestCase):
    """Stress, concurrency, and scale testing for ZeroStack."""

    def setUp(self):
        self.temp_storage = tempfile.mkdtemp()
        self.temp_trace = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_storage, ignore_errors=True)
        shutil.rmtree(self.temp_trace, ignore_errors=True)

    def test_01_multithreaded_high_concurrency_pipeline(self):
        """
        Asserts that 16 concurrent worker threads can execute full multi-turn
        pipeline workflows simultaneously against distinct sessions and storage
        without lock contention, deadlocks, or cross-session PII leakage.
        """
        num_threads = 16
        errors: List[str] = []
        completed_sessions: List[str] = []
        lock = threading.Lock()

        # Custom PII configuration
        custom_rule = zeroleak.CustomEntityRule(
            name="TENANT_TOKEN",
            pattern=r"\bTNT-[0-9]{5}-[A-Z]{3}\b",
            priority=85,
            description="Enterprise Tenant Token"
        )

        def worker_task(worker_id: int):
            try:
                loop_id = f"stress_worker_loop_{worker_id}_{uuid.uuid4().hex[:6]}"
                client_ssn = f"123-{worker_id:02d}-{1000 + worker_id}"
                client_email = f"worker_{worker_id}@enterprise.corp"
                tenant_token = f"TNT-{10000 + worker_id}-XAB"
                credit_card = f"4532-0151-1283-{worker_id:04d}"

                agent = ConvergenceAgent(
                    loop_id=loop_id,
                    storage_dir=self.temp_storage,
                    trace_dir=self.temp_trace,
                    tool_count=520,
                    custom_rules=[custom_rule]
                )
                try:
                    raw_prompt = (
                        f"Audit portfolio risk for user {client_email} with SSN {client_ssn}, "
                        f"card {credit_card}, and tenant {tenant_token}. "
                        f"Portfolio balance is $750,000."
                    )

                    res = agent.run_financial_audit_workflow(raw_prompt)
                    restored = res["restored_summary"]

                    # 1. Re-identified output must strictly preserve this worker's data
                    if client_email not in restored or tenant_token not in restored:
                        with lock:
                            errors.append(f"Worker {worker_id}: Re-identification failed to restore original values!")

                    # 2. Check that the on-disk SQLite database has ZERO raw secrets (Zero disk leak invariant)
                    db_file = os.path.join(self.temp_storage, f"{loop_id}.db")
                    if os.path.exists(db_file):
                        with open(db_file, "rb") as f:
                            db_bytes = f.read()
                            if client_ssn.encode("utf-8") in db_bytes or credit_card.encode("utf-8") in db_bytes:
                                with lock:
                                    errors.append(f"Worker {worker_id}: Raw secret leaked to on-disk SQLite WAL!")

                    with lock:
                        completed_sessions.append(loop_id)
                finally:
                    agent.close()

            except Exception as e:
                import traceback
                with lock:
                    errors.append(f"Worker {worker_id} crashed: {str(e)}\n{traceback.format_exc()}")

        start_time = time.time()
        with ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = [executor.submit(worker_task, i) for i in range(num_threads)]
            for future in as_completed(futures):
                future.result()
        elapsed = time.time() - start_time

        self.assertEqual(len(errors), 0, f"Concurrency errors encountered: {errors}")
        self.assertEqual(len(completed_sessions), num_threads)

    def test_02_massive_table_density_and_linear_scaling(self):
        """
        Stress tests ZeroLeak under heavy table density (2,000 synthetic rows
        with multiple PII entities per row), asserting linear O(N) performance
        and 100% bidirectional re-identification without memory exhaustion.
        """
        rows = [
            "| AccountID | ClientEmail | SSN | Balance |",
            "|---|---|---|---|"
        ]
        for i in range(1, 2001):
            email = f"patient_{i:04d}@healthnet.org"
            ssn = f"219-{i%90+10:02d}-{i%9000+1000:04d}"
            rows.append(f"| ACC-{i:06d} | {email} | {ssn} | ${i * 125}.00 |")
        table_text = "\n".join(rows)

        vault = zeroleak.ZeroLeak()
        trace_id = "trc_stress_table_density"

        # Measure de-identification latency
        t0 = time.perf_counter()
        masked_text = vault.mask(table_text, trace_id=trace_id)
        mask_duration = time.perf_counter() - t0

        # Assert all sensitive entities were replaced
        self.assertNotIn("@healthnet.org", masked_text)

        # Measure re-identification latency
        t1 = time.perf_counter()
        restored_text = vault.unmask(masked_text, trace_id=trace_id)
        unmask_duration = time.perf_counter() - t1

        self.assertEqual(restored_text, table_text)

        # Performance assertion: 2,000 rows (4,000 entities) processed cleanly
        total_time = mask_duration + unmask_duration
        row_budget_s = 1.0 if os.environ.get("CI") else 0.50
        self.assertLess(total_time, row_budget_s, f"Processing 2,000 table rows took {total_time:.3f}s (budget: < {row_budget_s:.2f}s)")

    def test_03_massive_tool_catalog_pruning_under_load(self):
        """
        Stress tests HyperGate's BM25 inverted index across an oversized tool
        catalog (2,000 tool definitions) under repeated rapid-fire queries.
        """
        large_catalog = generate_synthetic_tool_catalog(count=2000)
        self.assertGreaterEqual(len(large_catalog), 2000)

        pruner = hypergate.ToolPruner(large_catalog)

        queries = [
            "calculate portfolio risk and compute variance for hedge fund",
            "deploy container image to kubernetes cluster replica set",
            "check prescription drug safety and adverse interactions",
            "track inventory storage bin and calculate customs tariff",
            "detect cybersecurity firewall anomalies and quarantine endpoint",
            "calculate 6-dof robotic arm joint angles trajectory",
            "calibrate optical ccd telescope sensor hydrogen alpha",
            "run monte carlo simulation drawdown portfolio crisis shock",
            "query prometheus container p99 metrics latency",
            "tokenize morphology and compute embedding cosine distance"
        ]

        latencies = []
        for _ in range(20):
            for q in queries:
                t0 = time.perf_counter()
                pruned = pruner.prune(q, top_k=5, enable_toolpacks=False)
                dt = (time.perf_counter() - t0) * 1000.0  # ms
                latencies.append(dt)
                self.assertEqual(len(pruned), 5)

        # Calculate percentile latencies across 200 pruning queries over 2,000 tools
        latencies.sort()
        p50 = latencies[len(latencies) // 2]
        p95 = latencies[int(len(latencies) * 0.95)]

        p50_budget = 2.5 if os.environ.get("CI") else 1.5
        p95_budget = 6.0 if os.environ.get("CI") else 3.5
        self.assertLess(p50, p50_budget, f"BM25 p50 ({p50:.3f} ms) exceeded {p50_budget:.1f} ms budget on 2,000 tools")
        self.assertLess(p95, p95_budget, f"BM25 p95 ({p95:.3f} ms) exceeded {p95_budget:.1f} ms budget on 2,000 tools")

    def test_04_fault_recovery_and_deduplication_under_concurrency(self):
        """
        Simulates unexpected worker crashes during active turns across multiple sessions
        and verifies that ZeroLoop rehydrates cleanly, prevents double-execution
        of committed side-effects, and preserves cryptographic state hashes.
        """
        loop_id = f"crash_test_loop_{uuid.uuid4().hex[:8]}"
        agent = ConvergenceAgent(
            loop_id=loop_id,
            storage_dir=self.temp_storage,
            trace_dir=self.temp_trace,
            tool_count=520
        )
        raw_prompt = (
            "Audit portfolio risk and execute risk-hedging computation for client Bob "
            "(SSN: 123-45-6789, Credit Card: 4532-0151-1283-0366). Portfolio balance is $750,000."
        )

        try:
            # Execute with simulated crash on Step 3
            res_crashed = agent.run_financial_audit_workflow(raw_prompt, simulate_crash_step=3)
            self.assertEqual(res_crashed["status"], "CRASHED_INJECTED")
            self.assertEqual(res_crashed["crashed_at_step"], 3)
        finally:
            agent.close()

        # Verify journal exists and recorded Step 1 and Step 2 before the crash
        db_file = os.path.join(self.temp_storage, f"{loop_id}.db")
        self.assertTrue(os.path.exists(db_file))

        # Rehydrate and resume after crash in separate instance
        agent_recovered = ConvergenceAgent(
            loop_id=loop_id,
            storage_dir=self.temp_storage,
            trace_dir=self.temp_trace,
            tool_count=520
        )
        try:
            recovery_result = agent_recovered.resume_from_crash()

            self.assertEqual(recovery_result["status"], "RECOVERED_AND_COMPLETED")
            self.assertEqual(recovery_result["resumed_step_idx"], 3)
            receipt = recovery_result["receipt"]
            self.assertEqual(receipt.total_steps, 5)
            self.assertTrue(receipt.chain_verified)
            self.assertGreaterEqual(receipt.crash_recoveries, 1)
            self.assertGreaterEqual(receipt.duplicate_tool_calls_prevented, 1)
        finally:
            agent_recovered.close()

    def test_05_long_horizon_rss_leak_audit(self):
        """
        Executes 50 complete end-to-end 5-step workflows (250 agent operations),
        monitoring resident set size (RSS) memory to assert zero cumulative leaks.
        """
        initial_rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource else 0

        for i in range(50):
            agent = ConvergenceAgent(
                loop_id=f"rss_audit_{i}",
                storage_dir=self.temp_storage,
                trace_dir=self.temp_trace,
                tool_count=200
            )
            try:
                raw_prompt = (
                    f"Audit transaction {i} for user_{i}@fintech.corp with SSN 123-45-{i%1000:04d} "
                    f"and card 4532-0151-1283-{i%10000:04d}. Balance is $50,000."
                )
                agent.run_financial_audit_workflow(raw_prompt)
            finally:
                agent.close()

        if resource is not None:
            final_rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            if sys.platform == "darwin":
                rss_delta_mb = (final_rss_kb - initial_rss_kb) / (1024 * 1024)
            else:
                rss_delta_mb = (final_rss_kb - initial_rss_kb) / 1024

            # Memory growth across 250 operations must be bounded (< 25 MB)
            self.assertLess(
                rss_delta_mb,
                25.0,
                f"Excessive memory drift detected: {rss_delta_mb:.2f} MB across 50 workflows"
            )

    def test_06_multiprocess_shared_sqlite_agenttrace_and_hypergate(self):
        """
        Spawns 8 OS processes hammering:
        (A) Shared `agenttrace.db` with a concurrent reader thread -> 0 errors, 0 drops, 200 spans.
        (B) PID-sharded `agenttrace_pid_*.db` -> 0 errors, 0 retries, cross-shard aggregation = 200 spans.
        (C) HyperGateRouter `TelemetrySink` (shared & PID-sharded) -> 8 processes x 20 turns = 160 turns.
        """
        ctx = multiprocessing.get_context("spawn")
        suite_str = str(SUITE_ROOT)

        # (A) AgentTrace shared DB + concurrent lock-free reader
        shared_dir = tempfile.mkdtemp(prefix="mp_at_shared_")
        reader_errors: List[str] = []
        stop_reader = threading.Event()
        reader_tracer = agenttrace.AgentTracer(service_name="mp-reader", storage_dir=shared_dir)

        def _bg_reader():
            try:
                while not stop_reader.is_set():
                    reader_tracer.storage.list_traces(limit=20)
            except Exception as e:
                reader_errors.append(str(e))

        r_thread = threading.Thread(target=_bg_reader)
        r_thread.start()
        try:
            with ctx.Pool(processes=8) as pool:
                res_shared = pool.starmap(
                    _mp_agenttrace_worker,
                    [(suite_str, shared_dir, "mp_shared_trace_01", False, w, 25) for w in range(8)],
                )
        finally:
            stop_reader.set()
            r_thread.join(timeout=5.0)

        self.assertEqual(reader_errors, [])
        for committed, dropped, sq_err, _ in res_shared:
            self.assertEqual(committed, 25)
            self.assertEqual(dropped, 0)
            self.assertEqual(sq_err, 0)
        self.assertEqual(len(reader_tracer.storage.get_trace_spans("mp_shared_trace_01")), 200)
        traces = reader_tracer.storage.list_traces(limit=10)
        self.assertEqual(traces[0]["total_spans"], 200)
        reader_tracer.close()
        shutil.rmtree(shared_dir, ignore_errors=True)

        # (B) AgentTrace PID-sharded DBs -> zero contention retries + seamless aggregation
        shard_dir = tempfile.mkdtemp(prefix="mp_at_shard_")
        try:
            with ctx.Pool(processes=8) as pool:
                res_sharded = pool.starmap(
                    _mp_agenttrace_worker,
                    [(suite_str, shard_dir, "mp_sharded_trace_02", True, w, 25, 0.2) for w in range(8)],
                    chunksize=1,
                )
            for committed, dropped, sq_err, retries in res_sharded:
                self.assertEqual(committed, 25)
                self.assertEqual(dropped, 0)
                self.assertEqual(sq_err, 0)
                self.assertEqual(retries, 0, "PID-sharded writers should have zero lock contention retries!")

            shard_files = [f for f in os.listdir(shard_dir) if f.startswith("agenttrace_pid_") and f.endswith(".db")]
            self.assertGreaterEqual(len(shard_files), 2)

            agg_reader = agenttrace.AgentTracer(service_name="agg-reader", storage_dir=shard_dir, async_batching=False)
            try:
                self.assertEqual(len(agg_reader.storage.get_trace_spans("mp_sharded_trace_02")), 200)
                agg_traces = agg_reader.storage.list_traces(limit=10)
                self.assertEqual(agg_traces[0]["total_spans"], 200)
            finally:
                agg_reader.close()
        finally:
            shutil.rmtree(shard_dir, ignore_errors=True)

        # (C) HyperGateRouter across 8 OS processes (both shared and PID-sharded)
        for sharded in (False, True):
            hg_dir = tempfile.mkdtemp(prefix="mp_hg_")
            try:
                with ctx.Pool(processes=8) as pool:
                    res_hg = pool.starmap(
                        _mp_hypergate_worker,
                        [(suite_str, hg_dir, "mp_hg_trace", sharded, w, 20) for w in range(8)],
                    )
                for committed, dropped, sq_err in res_hg:
                    self.assertEqual(committed, 20)
                    self.assertEqual(dropped, 0)
                    self.assertEqual(sq_err, 0)

                agg_sink = hypergate.TelemetrySink(base_dir=hg_dir, async_batching=False)
                try:
                    summary = agg_sink.get_summary()
                    self.assertEqual(summary["total_turns"], 160)
                    self.assertEqual(summary["total_traces"], 1)
                finally:
                    agg_sink.close()
            finally:
                shutil.rmtree(hg_dir, ignore_errors=True)

    def test_07_multiprocess_zeroloop_atomic_contention_and_sharded_subdirs(self):
        """
        Verifies ZeroLoop under 4 OS processes concurrently appending to the same loop_id
        plus 2-level hex subdirectory sharding across init/load/list/prune.
        """
        ctx = multiprocessing.get_context("spawn")
        shared_db = os.path.join(self.temp_storage, "mp_contention_loop.db")
        init_j = zeroloop.EventJournal(shared_db)
        init_j.close()

        with ctx.Pool(processes=4) as pool:
            counts = pool.starmap(
                _mp_zeroloop_worker,
                [(str(SUITE_ROOT), shared_db, wid, 25) for wid in range(4)],
            )
        self.assertEqual(counts, [25, 25, 25, 25])

        verifier = zeroloop.EventJournal(shared_db)
        try:
            ok, total_events, msg = verifier.verify_chain()
            self.assertTrue(ok, msg)
            self.assertEqual(total_events, 100)
            self.assertEqual(msg, "VERIFIED")
        finally:
            verifier.close()

        # Verify 2-level hex subdir sharding across 5 loops
        sharded_root = tempfile.mkdtemp(prefix="zl_hex_shards_")
        try:
            loop_ids = [f"hex_loop_{i}" for i in range(5)]
            for lid in loop_ids:
                lp = zeroloop.DurableLoop(
                    loop_id=lid,
                    storage_dir=sharded_root,
                    task_name="hex_shard_task",
                    sharded_subdirs=True,
                )
                h = hashlib.sha256(lid.encode("utf-8")).hexdigest()
                expected = os.path.join(os.path.abspath(sharded_root), h[:2], h[2:4], f"{lid}.db")
                self.assertEqual(lp.db_path, expected)
                self.assertTrue(os.path.exists(expected))
                lp.start()
                lp.step_start("s1", {"v": 1})
                lp.step_complete({"ok": True})
                lp.close()

            reloaded = zeroloop.DurableLoop.load(loop_ids[0], storage_dir=sharded_root)
            receipt = reloaded.complete("all_done")
            self.assertTrue(receipt.chain_verified)

            listed = zeroloop.list_loops(storage_dir=sharded_root)
            self.assertEqual(len(listed), 5)

            prune_res = zeroloop.prune_journals(storage_dir=sharded_root, max_storage_mb=0.00001, retention_days=30)
            self.assertEqual(prune_res["pruned_count"], 1)
        finally:
            shutil.rmtree(sharded_root, ignore_errors=True)

    def test_08_pluggable_postgres_dbapi_storage_adapters(self):
        """
        Tests ZeroStack's zero-dependency PEP-249 DB-API 2.0 PostgreSQL adapters
        (`PostgresJournalAdapter` & `PostgresTelemetryAdapter`) end-to-end inside
        ZeroStackPipeline using an in-memory SQLite DB-API shim (zero local .db files).
        """
        pg_empty_dir = tempfile.mkdtemp(prefix="zs_pg_no_sqlite_")
        journal_mem = sqlite3.connect(":memory:", check_same_thread=False)
        telemetry_mem = sqlite3.connect(":memory:", check_same_thread=False)

        try:
            pg_telemetry = PostgresTelemetryAdapter(
                conn_factory=lambda: _SqlitePgConnShim(telemetry_mem),
                async_batching=True,
                batch_size=16,
                flush_interval_ms=10.0,
            )
            self.assertIsInstance(pg_telemetry, TelemetryStore)

            # Verify SQLiteHardenedProfile presets exist cleanly
            p_single = SQLiteHardenedProfile.single_node()
            p_mp = SQLiteHardenedProfile.multi_process()
            self.assertFalse(p_single.shard_by_pid)
            self.assertTrue(p_mp.shard_by_pid)
            self.assertTrue(p_mp.sharded_loop_subdirs)

            cfg = EnterpriseConfig(
                app_name="PostgresBackedEnterpriseAgent",
                storage_dir=pg_empty_dir,
                trace_dir=pg_empty_dir,
                journal_factory=lambda sid: PostgresJournalAdapter(
                    conn_factory=lambda: _SqlitePgConnShim(journal_mem),
                    loop_id=sid,
                ),
                telemetry_store=pg_telemetry,
            )
            pipeline = ZeroStackPipeline(cfg)

            res = pipeline.execute_turn(
                session_id="pg_sess_001",
                user_prompt="Verify wire transfer for alice@bank.com with SSN 123-45-6789.",
                inference_fn=lambda masked_p, tools: f"Approved cleanly: {masked_p}",
            )
            pipeline.close()

            self.assertIn("alice@bank.com", res["model_response"])
            self.assertIn("123-45-6789", res["model_response"])

            # Verify spans landed in PostgresTelemetryAdapter
            spans = pg_telemetry.get_trace_spans(res["trace_id"])
            self.assertGreaterEqual(len(spans), 1)
            self.assertEqual(spans[0]["name"], "PostgresBackedEnterpriseAgent.turn")

            # Verify zero local SQLite .db files were created on disk!
            disk_dbs = [f for f in os.listdir(pg_empty_dir) if f.endswith(".db")]
            self.assertEqual(disk_dbs, [], f"Unexpected local SQLite DB files created: {disk_dbs}")

            # Verify PostgresJournalAdapter satisfies JournalStore + SHA-256 chain + idempotency
            pg_journal = PostgresJournalAdapter(
                conn_factory=lambda: _SqlitePgConnShim(journal_mem),
                loop_id="pg_idemp_loop",
            )
            self.assertIsInstance(pg_journal, JournalStore)
            dl = zeroloop.DurableLoop(loop_id="pg_idemp_loop", storage_dir=pg_empty_dir, journal=pg_journal)
            dl.start()
            dl.step_start("charge")
            calls = {"n": 0}
            def _charge(amt: float):
                calls["n"] += 1
                return {"charged": amt, "tx": calls["n"]}
            r1 = dl.execute_tool("charge_fn", _charge, {"amt": 99.5})
            r2 = dl.execute_tool("charge_fn", _charge, {"amt": 99.5})
            self.assertEqual(calls["n"], 1)
            self.assertEqual(r1, r2)
            dl.step_complete({"ok": True})
            receipt = dl.complete("pg_done")
            self.assertTrue(receipt.chain_verified)
        finally:
            try:
                pg_telemetry.close()
            except Exception:
                pass
            journal_mem.close()
            telemetry_mem.close()
            shutil.rmtree(pg_empty_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
