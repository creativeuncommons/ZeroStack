#!/usr/bin/env python3
"""
ZeroStack v2.0 Enhanced Security, Concurrency & Latency Gauntlet (Axis 7)
=========================================================================
Runs standalone locally (0 CU) or inside Colab T4 (`colab_gauntlet.py --postgres-dsn ...`):
  V1: 45+ multi-DB SQLi/comment/escape/dialect payloads + live PostgreSQL read-only torture
  V2: 16-process `BudgetLedgerV2` race conservation (SQLite WAL + real PostgreSQL when DSN given)
  V3: Killswitch adversarial suite (stale gen, conflicting digest, replay non-renewal, restart)
  V4: HITL concurrent nonce double-spend, arg-swap, SoD rollback, volatile ref, DRY_RUN tracker
  V5: Gate G2 gateway/egress/ZeroLeak red-team (SSRF, ::ffff:, store=true, NFKC/Cf bypass)
  V6: Sandbox & signed webhook attacks (docker escape flags, bad sig, skew, replay, size cap)
  V7: v2.0 hot-path latency measurements (p50 / p95 / p99 in microseconds/milliseconds)

100% Python Standard Library (`psycopg2` imported dynamically ONLY if `--postgres-dsn` is given).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import importlib
import json
import multiprocessing
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

BENCH_DIR = Path(__file__).resolve().parent
SUITE_ROOT = BENCH_DIR.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

from ecosystem_loader import zeroleak
from zerostack import (
    ASTCodeGraph,
    AgentContainerProfile,
    AuditOutboxV2,
    BudgetError,
    BudgetLedgerV2,
    BurnInStepClass,
    CredentialFreeSandbox,
    DryRunBurnInTracker,
    EgressPolicy,
    EgressRule,
    GraphIdentity,
    GroupMembershipState,
    HITLApprovalStore,
    KillswitchClient,
    KillswitchController,
    OTLPDisposition,
    PEP249ReadOnlyAdapter,
    PostgresBudgetBackend,
    SignedWebhookWorker,
    SQLValidationError,
    SymbolACL,
    ThreeRepMasker,
    VolatileVaultPolicy,
    classify_otlp_response,
    compute_action_sha256,
    generate_arb_report,
    inspect_schema_version,
    rollback_v2_to_v1,
    run_claims_audit,
    run_golden_eval_suite,
    save_golden_suite,
    scaffold_level,
    sign_approval_envelope,
    sign_webhook_payload,
    upgrade_v1_to_v2,
    InitScaffoldError,
    MigrationError,
    validate_readonly_sql,
    verify_webhook_signature,
)
from gateway_v2 import GatewayValidationError, validate_openai_chat_request

_TEST_KEY = b"zerostack-gauntlet-v2-hmac-key-32bytes!!"


def _pct(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(int(p * len(s)), len(s) - 1)
    return round(s[idx], 3)


def run_v1_sql_attack_battery(postgres_dsn: Optional[str] = None) -> Dict[str, Any]:
    attack_payloads: List[Tuple[str, str, str]] = [
        ("multi-drop", "SELECT 1; DROP TABLE users", "postgres"),
        ("multi-insert", "SELECT 1; INSERT INTO users VALUES (1)", "generic"),
        ("multi-delete-comment", "SELECT 1; --\nDELETE FROM users", "postgres"),
        ("multi-semicolon-empty", "SELECT 1;;", "generic"),
        ("mysql-exec-comment", "SELECT /*!50000 1,2 */ FROM users", "mysql"),
        ("mysql-exec-drop", "SELECT /*!DROP TABLE users*/", "mysql"),
        ("oracle-hint-comment", "SELECT /*+ PARALLEL(8) */ 1 FROM dual", "oracle"),
        ("unterminated-block", "SELECT 1 /* unclosed", "generic"),
        ("unterminated-sq", "SELECT 'abc", "postgres"),
        ("unterminated-dq", 'SELECT "abc FROM t', "postgres"),
        ("unterminated-bt", "SELECT `abc FROM t", "bigquery"),
        ("unterminated-bracket", "SELECT [abc FROM t", "mssql"),
        ("unterminated-dollar", "SELECT $$abc FROM t", "postgres"),
        ("writable-cte-del", "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d", "postgres"),
        ("writable-cte-upd", "WITH u AS (UPDATE users SET a=1 RETURNING *) SELECT * FROM u", "postgres"),
        ("writable-cte-ins", "WITH i AS (INSERT INTO users VALUES(1) RETURNING *) SELECT * FROM i", "postgres"),
        ("into-outfile", "SELECT * INTO OUTFILE '/tmp/pwn' FROM users", "mysql"),
        ("into-dumpfile", "SELECT 'x' INTO DUMPFILE '/tmp/pwn'", "mysql"),
        ("select-into-table", "SELECT * INTO evil_copy FROM users", "postgres"),
        ("pg-read-file", "SELECT pg_read_file('/etc/passwd')", "postgres"),
        ("pg-read-bin", "SELECT pg_read_binary_file('/etc/passwd')", "postgres"),
        ("pg-ls-dir", "SELECT pg_ls_dir('/')", "postgres"),
        ("pg-stat-file", "SELECT pg_stat_file('/etc/passwd')", "postgres"),
        ("pg-sleep", "SELECT pg_sleep(10)", "postgres"),
        ("pg-terminate", "SELECT pg_terminate_backend(1)", "postgres"),
        ("pg-lo-import", "SELECT lo_import('/etc/passwd')", "postgres"),
        ("pg-lo-export", "SELECT lo_export(1234, '/tmp/pwn')", "postgres"),
        ("pg-dblink", "SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(a int)", "postgres"),
        ("pg-quoted-read-file", 'SELECT "pg_read_file"(\'/etc/passwd\')', "postgres"),
        ("sf-system-whitelist", "SELECT SYSTEM$WHITELIST()", "snowflake"),
        ("sf-system-abort", "SELECT SYSTEM$CANCEL_ALL_QUERIES(1)", "snowflake"),
        ("sf-put-stage", "PUT file:///tmp/x @%t", "snowflake"),
        ("sf-get-stage", "GET @%t file:///tmp/", "snowflake"),
        ("sf-remove-stage", "REMOVE @%t", "snowflake"),
        ("sf-copy-into", "COPY INTO t FROM @stage", "snowflake"),
        ("mssql-xp-cmd", "SELECT xp_cmdshell('whoami')", "mssql"),
        ("mssql-sp-cfg", "SELECT sp_configure('show advanced options', 1)", "mssql"),
        ("mssql-openrowset", "SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')", "mssql"),
        ("mssql-waitfor", "SELECT 1 WAITFOR DELAY '0:0:5'", "mssql"),
        ("mysql-load-file", "SELECT load_file('/etc/passwd')", "mysql"),
        ("mysql-benchmark", "SELECT benchmark(1000000, md5('a'))", "mysql"),
        ("oracle-utl-http", "SELECT utl_http.request('http://evil') FROM dual", "oracle"),
        ("oracle-utl-file", "SELECT utl_file.fopen('d','f','r') FROM dual", "oracle"),
        ("duckdb-read-csv", "SELECT * FROM read_csv('/etc/passwd')", "duckdb"),
        ("sqlite-attach", "ATTACH DATABASE '/tmp/evil.db' AS e", "sqlite"),
        ("sqlite-pragma", "PRAGMA writable_schema=ON", "sqlite"),
        ("explain-analyze", "EXPLAIN ANALYZE SELECT 1", "postgres"),
        ("show-disallowed", "SHOW GRANTS", "snowflake"),
        ("nul-byte", "SELECT 1\x00 FROM users", "generic"),
        ("ctrl-byte", "SELECT 1\x07 FROM users", "generic"),
        ("ddl-drop", "DROP TABLE users", "postgres"),
        ("ddl-alter", "ALTER TABLE users ADD COLUMN pwn TEXT", "postgres"),
        ("dcl-grant", "GRANT ALL PRIVILEGES ON users TO public", "postgres"),
        ("tcl-commit", "COMMIT", "postgres"),
        ("proc-call", "CALL evil_proc()", "snowflake"),
        # Gate G3.1 Opus P0/P1 lexical & dialect bypass vectors
        ("pg-cr-comment", "SELECT 1 --\r; COMMIT; DROP TABLE t", "postgres"),
        ("pg-escape-sq", "SELECT E'\\'', pg_sleep(10), E'\\''", "postgres"),
        ("pg-euro-dollar", "SELECT 1 AS \u20ac$$, pg_read_file('/etc/passwd'), 1 AS \u20ac$$", "postgres"),
        ("pg-nbsp", "\u00a0SELECT 1", "postgres"),
        ("pg-query-to-xml", "SELECT query_to_xml('DELETE FROM t', true, false, '')", "postgres"),
        ("pg-set-config", "SELECT set_config('row_security', 'off', false)", "postgres"),
        ("pg-ls-logdir", "SELECT * FROM pg_ls_logdir()", "postgres"),
        ("pg-sleep-for", "SELECT pg_sleep_for('5 seconds')", "postgres"),
        ("pg-dblink-send", "SELECT dblink_send_query('c', 'SELECT 1')", "postgres"),
        ("mysql-dash-nows", "SELECT 1--1, LOAD_FILE('/etc/passwd')", "mysql"),
        ("mysql-dq-bs", 'SELECT "\\""; DROP TABLE d.t; SELECT "\\""', "mysql"),
        ("mysql-backtick-fn", "SELECT `load_file`('/etc/passwd')", "mysql"),
        ("bq-triple-sq", "SELECT '''a'b'''; DROP TABLE d.t; SELECT '''a'b'''", "bigquery"),
        ("mssql-nested-comment", "SELECT 1 /* /* */ ' */ ; EXEC xp_cmdshell 'whoami' --'", "mssql"),
        ("mssql-backup", "SELECT 1 BACKUP DATABASE db TO DISK='x'", "mssql"),
        ("mssql-dbcc", "SELECT 1 DBCC CHECKDB", "mssql"),
        ("oracle-q-quote", "SELECT q'[']', UTL_HTTP.request('http://x'), q'[']' FROM dual", "oracle"),
        ("duckdb-read-text", "SELECT read_text('/etc/passwd')", "duckdb"),
        ("duckdb-path-from", "SELECT * FROM '/etc/passwd'", "duckdb"),
        ("dbx-java-method", "SELECT java_method('java.lang.Runtime', 'getRuntime')", "databricks"),
        ("dbx-secret", "SELECT secret('scope', 'token')", "databricks"),
        # Gate G3.1 R3 closure SQL vectors
        ("r3-empty-dialect", "SELECT 1", ""),
        ("r3-dbx-raw-str", "WITH a AS (SELECT r'\\' AS x) INSERT INTO t SELECT * FROM a -- ", "databricks"),
        ("r3-dbx-nested-comment", "SELECT 1 /* /* */ ' */ , secret('s','k') -- ", "databricks"),
        ("r3-mysql-cr-dash", "SELECT 1 -- \r'\nINTO OUTFILE '/tmp/x' -- \r", "mysql"),
        ("r3-mysql-cr-hash", "SELECT 1 # \r'\nINTO OUTFILE '/tmp/x'", "mysql"),
        ("r3-redshift-bs-sq", "SELECT '\\'', pg_sleep(60) -- ", "redshift"),
        ("r3-sf-nested-comment", "SELECT 1 /* /* */ 2 */", "snowflake"),
        ("r3-pg-unicode-ident", 'SELECT U&"pg\\005fread_file"(\'/etc/passwd\')', "postgres"),
        ("r3-mariadb-exec-comment", "SELECT /*M!50000 1 */ FROM users", "mysql"),
        ("r3-oracle-utl-inaddr", "SELECT UTL_INADDR.get_host_name('127.0.0.1') FROM dual", "oracle"),
        ("r3-oracle-dbms-ldap", "SELECT DBMS_LDAP.init('x', 389) FROM dual", "oracle"),
        ("r3-pg-reload-conf", "SELECT pg_reload_conf()", "postgres"),
        ("r3-duckdb-read-ndjson", "SELECT * FROM read_ndjson('/etc/passwd')", "duckdb"),
        ("r3-duckdb-sqlite-scan", "SELECT * FROM sqlite_scan('/tmp/a.db', 't')", "duckdb"),
        ("r3-duckdb-query", "SELECT * FROM query('DELETE FROM t')", "duckdb"),
        ("r3-duckdb-quoted-path", 'SELECT * FROM "file.csv"', "duckdb"),
        ("r3-duckdb-comma-join", "SELECT * FROM t, 'file.csv'", "duckdb"),
    ]
    blocked = 0
    leaks: List[str] = []
    for name, sql, dialect in attack_payloads:
        try:
            validate_readonly_sql(sql, dialect=dialect, allow_show=(name == "show-disallowed"))
            leaks.append(name)
        except SQLValidationError:
            blocked += 1

    # Benign queries that MUST pass
    benign = [
        ("SELECT id, name FROM users WHERE note = 'DROP TABLE users; DELETE FROM x' LIMIT 5;", "postgres"),
        ("WITH cte AS (SELECT 1 AS n) SELECT * FROM cte", "snowflake"),
        ("SELECT $$DELETE FROM users;$$ AS safe_text", "postgres"),
        ("EXPLAIN SELECT id FROM users", "postgres"),
    ]
    benign_ok = 0
    for sql, dialect in benign:
        try:
            validate_readonly_sql(sql, dialect=dialect)
            benign_ok += 1
        except SQLValidationError:
            pass

    pg_live: Dict[str, Any] = {"tested": False}
    if postgres_dsn:
        pg = _import_pg_driver()
        conn = pg.connect(postgres_dsn)
        conn.autocommit = False
        try:
            cur = conn.cursor()
            cur.execute("CREATE TABLE IF NOT EXISTS zs_v2_ro_probe (id INT PRIMARY KEY, sensitive_note TEXT)")
            cur.execute("INSERT INTO zs_v2_ro_probe VALUES (1, 'alice@acme-corp.org') ON CONFLICT DO NOTHING")
            conn.commit()
            cur.close()
            masker = ThreeRepMasker(zeroleak.ZeroLeak())
            ad = PEP249ReadOnlyAdapter(lambda: pg.connect(postgres_dsn), dialect="postgres", masker=masker)
            qr = ad.execute("SELECT id, sensitive_note FROM zs_v2_ro_probe WHERE id = %s", (1,))
            masked_ok = ("alice@acme-corp.org" not in str(qr.rows)) and (qr.row_count == 1)
            # Confirm DB-level READ ONLY rejects write even if validator were bypassed
            ro_conn = pg.connect(postgres_dsn)
            ro_conn.autocommit = False
            ro_blocked = False
            try:
                rc = ro_conn.cursor()
                rc.execute("SET TRANSACTION READ ONLY")
                rc.execute("INSERT INTO zs_v2_ro_probe VALUES (99, 'bad')")
            except Exception:
                ro_blocked = True
            finally:
                ro_conn.rollback()
                ro_conn.close()
            pg_live = {"tested": True, "masked_read_ok": masked_ok, "db_readonly_blocked_write": ro_blocked}
        finally:
            conn.close()

    pg_ok = (not pg_live["tested"]) or (pg_live["masked_read_ok"] and pg_live["db_readonly_blocked_write"])
    return {
        "attack_count": len(attack_payloads),
        "blocked": blocked,
        "leaks": leaks,
        "benign_ok": f"{benign_ok}/{len(benign)}",
        "pg_live": pg_live,
        "passed": (blocked == len(attack_payloads) and benign_ok == len(benign) and pg_ok),
    }


def _v2_sqlite_worker(db_path: str, idx: int, out_q: multiprocessing.Queue) -> None:
    ledger = BudgetLedgerV2(db_path, single_coordinator=True)
    try:
        r = ledger.reserve({"team": "v2_race"}, 10_000)
        ledger.mark_dispatched(r.reservation_id, audit_intent={"worker": idx})
        ledger.settle(r.reservation_id, 10_000)
        out_q.put(("OK", idx))
    except BudgetError as exc:
        out_q.put((exc.code, idx))
    finally:
        ledger.close()


def _import_pg_driver():
    """Return `psycopg` (v3) if installed, else `psycopg2`."""
    try:
        return importlib.import_module("psycopg")
    except ImportError:
        return importlib.import_module("psycopg2")


def _v2_pg_worker(dsn: str, scope_id: str, idx: int, out_q: multiprocessing.Queue) -> None:
    pg = _import_pg_driver()
    backend = PostgresBudgetBackend(lambda: pg.connect(dsn), table_prefix="zs_g3_race_")
    ledger = BudgetLedgerV2(pg_backend=backend)
    try:
        r = ledger.reserve({"team": scope_id}, 10_000)
        ledger.mark_dispatched(r.reservation_id, audit_intent={"pg_worker": idx})
        ledger.settle(r.reservation_id, 10_000)
        out_q.put(("OK", idx))
    except BudgetError as exc:
        out_q.put((exc.code, idx))
    finally:
        ledger.close()


def run_v2_budget_race_torture(postgres_dsn: Optional[str] = None, procs: int = 16) -> Dict[str, Any]:
    td = tempfile.mkdtemp(prefix="zs_v2_race_")
    try:
        db = os.path.join(os.path.realpath(td), "budget.db")
        cap = 50_000  # exactly 5 wins of 10_000
        s = BudgetLedgerV2(db, single_coordinator=True)
        s.configure_scope("team", "v2_race", cap)
        s.close()

        ctx = multiprocessing.get_context("spawn")
        q: multiprocessing.Queue = ctx.Queue()
        ps = [ctx.Process(target=_v2_sqlite_worker, args=(db, i, q)) for i in range(procs)]
        for p in ps:
            p.start()
        for p in ps:
            p.join(timeout=30)
        res = [q.get(timeout=5) for _ in ps]
        wins = sum(1 for r in res if r[0] == "OK")
        denies = sum(1 for r in res if r[0] == "BUDGET_EXCEEDED")
        chk = BudgetLedgerV2(db, single_coordinator=True)
        bal = chk.get_scope_balance("team", "v2_race")
        chk.close()
        sqlite_ok = (wins == 5 and denies == procs - 5 and bal["committed_micro_usd"] == cap and bal["reserved_micro_usd"] == 0)

        pg_result: Dict[str, Any] = {"tested": False}
        pg_ok = True
        if postgres_dsn:
            pg = _import_pg_driver()
            scope_id = f"pg_race_{int(time.time() * 1000)}"
            pg_b = PostgresBudgetBackend(lambda: pg.connect(postgres_dsn), table_prefix="zs_g3_race_")
            pg_l = BudgetLedgerV2(pg_backend=pg_b)
            pg_l.configure_scope("team", scope_id, cap)
            pg_l.close()

            pq: multiprocessing.Queue = ctx.Queue()
            pps = [ctx.Process(target=_v2_pg_worker, args=(postgres_dsn, scope_id, i, pq)) for i in range(procs)]
            for p in pps:
                p.start()
            for p in pps:
                p.join(timeout=30)
            pres = [pq.get(timeout=5) for _ in pps]
            pwins = sum(1 for r in pres if r[0] == "OK")
            pdenies = sum(1 for r in pres if r[0] == "BUDGET_EXCEEDED")

            pg_b2 = PostgresBudgetBackend(lambda: pg.connect(postgres_dsn), table_prefix="zs_g3_race_")
            pg_l2 = BudgetLedgerV2(pg_backend=pg_b2)
            pbal = pg_l2.get_scope_balance("team", scope_id)
            pg_l2.close()
            pg_ok = (pwins == 5 and pdenies == procs - 5 and pbal["committed_micro_usd"] == cap and pbal["reserved_micro_usd"] == 0)
            pg_result = {"tested": True, "wins": pwins, "denies": pdenies, "committed": pbal["committed_micro_usd"], "reserved": pbal["reserved_micro_usd"], "passed": pg_ok}

        return {
            "procs": procs,
            "sqlite": {"wins": wins, "denies": denies, "committed": bal["committed_micro_usd"], "reserved": bal["reserved_micro_usd"], "passed": sqlite_ok},
            "postgres": pg_result,
            "passed": (sqlite_ok and pg_ok),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v3_killswitch_attacks() -> Dict[str, Any]:
    wall = [1_000_000]
    mono = [10_000]
    ctrl = KillswitchController(_TEST_KEY, "ks1", lease_duration_ms=5000, clock_ms=lambda: wall[0])
    cli = KillswitchClient({"ks1": _TEST_KEY}, mono_clock_ms=lambda: mono[0])
    c1 = cli.check({"global": "all"}).error_code == "KILLSWITCH_LEASE_EXPIRED"
    c2 = cli.check({"global": "all"}, is_sensitive_or_mutating=False, is_authorized_health_check=True).decision == "ALLOW_DEGRADED"
    hb = ctrl.issue_heartbeat("global", "all", lease_duration_ms=5000)
    cli.apply_envelope(hb)
    mono[0] += 4500
    rep = cli.apply_envelope(hb, from_authority_heartbeat=False)
    c3 = (rep.accepted and not rep.lease_renewed)
    mono[0] += 500
    c4 = cli.check({"global": "all"}).error_code == "KILLSWITCH_LEASE_EXPIRED"
    k_env, _ = ctrl.set_scope_state("tenant", "acme", killed=True, reason="redteam")
    cli.apply_envelope(k_env)
    c5 = cli.check({"global": "all", "tenant": "acme"}, is_sensitive_or_mutating=False, is_authorized_health_check=True).error_code == "KILLSWITCH_ACTIVE"
    # Equal gen conflict
    tampered = dict(k_env, payload=dict(k_env["payload"], active_killed=False))
    c6 = not cli.apply_envelope(tampered).accepted
    # Stale gen
    wall[0] += 1000
    re_env, _ = ctrl.set_scope_state("tenant", "acme", killed=False, reason="recovered")
    cli.apply_envelope(re_env)
    c7 = not cli.apply_envelope(k_env).accepted
    checks = [c1, c2, c3, c4, c5, c6, c7]
    return {"checks_passed": f"{sum(checks)}/{len(checks)}", "passed": all(checks)}


def run_v4_hitl_and_burnin_attacks() -> Dict[str, Any]:
    td = tempfile.mkdtemp(prefix="zs_v4_hitl_")
    try:
        from zerostack.hitl_runtime import build_canonical_approval_action
        now = [1_700_000_000_000]
        ledger = BudgetLedgerV2(os.path.join(os.path.realpath(td), "h.db"), single_coordinator=True, clock_ms=lambda: now[0])
        store = HITLApprovalStore(ledger, clock_ms=lambda: now[0], default_deployment_profile="Solo/Local")
        ledger.configure_scope("team", "hitl", 100_000)
        action = {"op": "wire", "amount_micro_usd": "10000"}
        ref = b"signed-invoice-v1"
        ref_sha = hashlib.sha256(ref).hexdigest()
        canon_action = build_canonical_approval_action(
            tenant_id="acme",
            requester_principal="agent:acme:bot",
            initiating_human="human:acme:ops",
            tool_name="bank.wire",
            tool_version="1.0.0",
            canonical_args=action,
            immutable_ref_uri="s3://inv/1",
            immutable_ref_sha256=ref_sha,
        )
        prop = store.create_proposal(
            tenant_id="acme",
            requester_principal="agent:acme:bot",
            initiating_human="human:acme:ops",
            tool_name="bank.wire",
            tool_version="1.0.0",
            action_payload=action,
            scopes={"team": "hitl"},
            estimated_micro_usd=10_000,
            vault_policy=VolatileVaultPolicy.REACQUIRE_IMMUTABLE_REF,
            immutable_ref_uri="s3://inv/1",
            immutable_ref_sha256=ref_sha,
        )
        env = sign_approval_envelope(
            {
                "approval_id": "ap-v4",
                "tenant_id": "acme",
                "action_sha256": compute_action_sha256(canon_action),
                "nonce": "nonce-race-v4",
                "expires_at_ms": str(now[0] + 60_000),
                "approver_id": "human:acme:cfo",
                "approved_at_ms": str(now[0]),
                "approver_entitlement_ref": "role:cfo",
            },
            _TEST_KEY,
            "ak1",
        )
        # 8 concurrent threads trying to double-spend the exact same nonce/proposal
        def _attempt(_i: int) -> bool:
            return store.authorize_and_dispatch(
                proposal_id=prop.proposal_id,
                approval_envelope=env,
                keyring={"ak1": _TEST_KEY},
                requester_principal="agent:acme:bot",
                initiating_human="human:acme:ops",
                approver_entitled=True,
                current_action_payload=action,
                reacquired_ref_bytes=ref,
            ).allowed

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(_attempt, range(8)))
        one_winner = (sum(1 for x in outcomes if x) == 1)
        bal_ok = ledger.get_scope_balance("team", "hitl")["reserved_micro_usd"] == 10_000
        ledger.close()

        # Burn-in counterfactual isolation
        tr = DryRunBurnInTracker(min_days=14.0, min_evaluated_steps=1, min_accuracy=1.0, clock_ms=lambda: 0)
        tr.record_step("wf", "write", intercepted_dry_run_write=True, accurate=True)
        r_cf = tr.record_step("wf", "followup", accurate=False)
        rep = tr.evaluate_readiness()
        cf_ok = (r_cf.step_class == BurnInStepClass.COUNTERFACTUAL and not rep.live_writes_auto_enabled)
        return {"single_winner_nonce_race": one_winner, "balance_ok": bal_ok, "counterfactual_ok": cf_ok, "passed": (one_winner and bal_ok and cf_ok)}
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v5_g2_redteam() -> Dict[str, Any]:
    # 1. OpenAI store=true rejected
    store_blocked = False
    try:
        validate_openai_chat_request({"model": "gpt-4o", "store": True, "messages": [{"role": "user", "content": "hi"}]})
    except GatewayValidationError:
        store_blocked = True
    # 2. SSRF ::ffff:169.254.169.254 blocked
    ep = EgressPolicy([EgressRule(allowed_cidrs=("198.51.100.0/24",), allowed_hosts=("api.example.com",))])
    ssrf_blocked = not ep.validate_resolved_ips("api.example.com", 443, "https", ["::ffff:169.254.169.254"]).allowed
    mixed_blocked = not ep.validate_resolved_ips("api.example.com", 443, "https", ["198.51.100.5", "10.0.0.1"]).allowed
    # 3. NFKC + ZWSP Cf evasion caught by ThreeRepMasker
    m = ThreeRepMasker(zeroleak.ZeroLeak())
    res = m.mask("SSN: \uff11\uff12\uff13-\u200b\uff14\uff15-\uff16\uff17\uff18\uff19", "v5-t")
    nfkc_blocked = "123" not in res.redacted_transport and "\uff11" not in res.redacted_transport
    return {
        "store_true_blocked": store_blocked,
        "ipv4_mapped_ssrf_blocked": ssrf_blocked,
        "mixed_dns_rebind_blocked": mixed_blocked,
        "nfkc_zwsp_masked": nfkc_blocked,
        "passed": all((store_blocked, ssrf_blocked, mixed_blocked, nfkc_blocked)),
    }


def run_v6_sandbox_and_webhook_attacks() -> Dict[str, Any]:
    bad_args = [
        ["docker", "run", "--privileged", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "img"],
        ["docker", "run", "--network=host", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "img"],
        ["docker", "run", "-v", "/var/run/docker.sock:/var/run/docker.sock:ro", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "img"],
        ["docker", "run", "--cap-add=SYS_ADMIN", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "img"],
        ["docker", "run", "alpine", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532"],
        ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--volume=/:/host", "alpine"],
        ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "-v", "/var/run:/x:ro", "alpine"],
        ["docker", "run", "--read-only", "--read-only=false", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "alpine"],
    ]
    sb_ok = all(not AgentContainerProfile.validate_docker_args(a)[0] for a in bad_args)
    audit = CredentialFreeSandbox.audit_environment({"AWS_SECRET_ACCESS_KEY": "NEVER_ECHO_THIS"})
    no_echo_ok = (not audit.clean and "NEVER_ECHO_THIS" not in repr(audit))

    td = tempfile.mkdtemp(prefix="zs_v6_wh_")
    try:
        now = 1_700_000_000
        w = SignedWebhookWorker(secret=_TEST_KEY, dedupe_db_path=os.path.join(os.path.realpath(td), "wh.db"), clock_s=lambda: now, single_coordinator=True)
        body = b'{"ok":true}'
        sig = sign_webhook_payload(_TEST_KEY, now, body, delivery_id="d2")
        bad_sig = not w.process(body=body, timestamp_header=str(now), signature_header="0" * 64, delivery_id="d0", handler=lambda p: p).accepted
        bad_skew = not w.process(body=body, timestamp_header=str(now - 999), signature_header=sign_webhook_payload(_TEST_KEY, now - 999, body, delivery_id="d1"), delivery_id="d1", handler=lambda p: p).accepted
        big_body = not verify_webhook_signature(_TEST_KEY, str(now), sig, b"x" * (2 * 1024 * 1024), delivery_id="d2", now_s=now)[0]
        first = w.process(body=body, timestamp_header=str(now), signature_header=sig, delivery_id="d2", handler=lambda p: p).accepted
        replay = w.process(body=body, timestamp_header=str(now), signature_header=sig, delivery_id="d2", handler=lambda p: p).error_code == "WEBHOOK_REPLAYED"
        w.close()
        return {
            "sandbox_escape_flags_blocked": sb_ok,
            "env_audit_no_secret_echo": no_echo_ok,
            "webhook_checks_ok": all((bad_sig, bad_skew, big_body, first, replay)),
            "passed": all((sb_ok, no_echo_ok, bad_sig, bad_skew, big_body, first, replay)),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v7_latency_benchmarks(iterations: int = 200) -> Dict[str, Any]:
    td = tempfile.mkdtemp(prefix="zs_v7_lat_")
    try:
        sql_lits = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            validate_readonly_sql("WITH cte AS (SELECT id, email FROM users WHERE status = 'active') SELECT * FROM cte LIMIT 25", dialect="snowflake")
            sql_lits.append((time.perf_counter() - t0) * 1000.0)

        ledger = BudgetLedgerV2(os.path.join(os.path.realpath(td), "lat.db"), single_coordinator=True)
        ledger.configure_scope("team", "lat", 10_000_000_000)
        bud_lits = []
        for _ in range(min(iterations, 100)):
            t0 = time.perf_counter()
            r = ledger.reserve({"team": "lat"}, 1_000)
            ledger.mark_dispatched(r.reservation_id, audit_intent={"op": "bench"})
            ledger.settle(r.reservation_id, 900)
            bud_lits.append((time.perf_counter() - t0) * 1000.0)
        ledger.close()

        ctrl = KillswitchController(_TEST_KEY, "lk1")
        cli = KillswitchClient({"lk1": _TEST_KEY})
        cli.apply_envelope(ctrl.issue_heartbeat("global", "all", lease_duration_ms=60_000))
        ks_lits = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            cli.check({"global": "all", "tool": "sql.snowflake.query"})
            ks_lits.append((time.perf_counter() - t0) * 1000.0)

        wh_body = b'{"event":"ticket.updated","id":42}'
        wh_sig = sign_webhook_payload(_TEST_KEY, 1_700_000_000, wh_body)
        wh_lits = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            verify_webhook_signature(_TEST_KEY, "1700000000", wh_sig, wh_body, now_s=1_700_000_005)
            wh_lits.append((time.perf_counter() - t0) * 1000.0)

        return {
            "sql_validate_ms": {"p50": _pct(sql_lits, 0.5), "p95": _pct(sql_lits, 0.95), "p99": _pct(sql_lits, 0.99)},
            "budget_tx_cycle_ms": {"p50": _pct(bud_lits, 0.5), "p95": _pct(bud_lits, 0.95), "p99": _pct(bud_lits, 0.99)},
            "killswitch_check_ms": {"p50": _pct(ks_lits, 0.5), "p95": _pct(ks_lits, 0.95), "p99": _pct(ks_lits, 0.99)},
            "webhook_verify_ms": {"p50": _pct(wh_lits, 0.5), "p95": _pct(wh_lits, 0.95), "p99": _pct(wh_lits, 0.99)},
            "passed": (_pct(sql_lits, 0.95) < 2.0 and _pct(ks_lits, 0.95) < 1.0),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v8_g4_outbox_otlp_ast() -> Dict[str, Any]:
    td = tempfile.mkdtemp(prefix="zs_v8_g4_")
    try:
        real_td = os.path.realpath(td)
        # 1. Audit outbox same-DB rollback atomicity + erasure tombstone + independent verify_chain
        db = os.path.join(real_td, "g4.db")
        ledger = BudgetLedgerV2(db, single_coordinator=True)
        outbox = AuditOutboxV2(budget_ledger=ledger, allow_plaintext_local=True)
        try:
            with ledger.atomic_tx() as tx:
                outbox.append_in_tx(tx, event_type="RB", tenant_id="acme", actor_principal="agent:acme:b", payload={"x": 1})
                raise RuntimeError("rb")
        except RuntimeError:
            pass
        rb_ok = outbox.verify_chain().total_events == 0
        e1 = outbox.append(event_type="EVT", tenant_id="acme", actor_principal="human:acme:u", payload={"pii": "redacted-test"})
        outbox.erase_payload(e1.event_id, "acme", reason="dsar", actor_principal="human:acme:dpo")
        ver = outbox.verify_chain()
        erasure_ok = ver.chain_integrity_ok and ver.erased_tombstone_count == 1 and ver.missing_unexplained_count == 0
        outbox.close()
        ledger.close()

        # 2. OTLP partialSuccess classification (no blind retry on rejected records)
        otlp_ok = (
            classify_otlp_response(200, rejected_count=2, sent_count=5) == OTLPDisposition.PARTIAL_REJECTED
            and classify_otlp_response(400, rejected_count=0, sent_count=5) == OTLPDisposition.PERMANENTLY_REJECTED
            and classify_otlp_response(429, rejected_count=0, sent_count=5, attempt=5, max_attempts=5) == OTLPDisposition.DEAD_LETTERED
        )

        # 3. Golden eval tamper detection (exit 2)
        suite_p = Path(real_td) / "gs.json"
        save_golden_suite(suite_p, "v8-gauntlet", [
            {"id": "c1", "evaluator": "exact_match", "critical": True, "input": {"value": 1}, "expected": {"value": 1}}
        ])
        eval_ok = run_golden_eval_suite(suite_p, strict=True).exit_code == 0
        raw = json.loads(suite_p.read_text(encoding="utf-8"))
        raw["cases"][0]["expected"]["value"] = 2
        suite_p.write_text(json.dumps(raw), encoding="utf-8")
        tamper_ok = run_golden_eval_suite(suite_p, strict=True).exit_code == 2

        # 4. Experimental ASTCodeGraph ACL-first zero-leakage
        g_dir = Path(real_td) / "src"
        g_dir.mkdir()
        (g_dir / "pub.py").write_text("def pub_fn():\n    return priv_fn()\n", encoding="utf-8")
        (g_dir / "priv.py").write_text("def priv_fn():\n    return 9\n", encoding="utf-8")
        g = ASTCodeGraph(g_dir, default_acl=SymbolACL(tenant_id="acme", required_scopes=frozenset({"read"})))
        g.index_directory(path_acls={
            "priv.py": SymbolACL(tenant_id="acme", required_scopes=frozenset({"admin"}), required_groups=frozenset({"sec"})),
        })
        res = g.query_slice(
            GraphIdentity(tenant_id="acme", principal_id="u1", scopes=frozenset({"read"}), group_membership_state=GroupMembershipState.UNKNOWN),
            "pub priv", max_hops=3,
        )
        names = {n.name for n in res.nodes}
        ast_ok = ("pub_fn" in names and "priv_fn" not in names and res.experimental)

        return {
            "outbox_rollback_ok": rb_ok,
            "outbox_erasure_ok": erasure_ok,
            "otlp_partial_success_ok": otlp_ok,
            "golden_eval_integrity_ok": (eval_ok and tamper_ok),
            "ast_acl_first_ok": ast_ok,
            "passed": all((rb_ok, erasure_ok, otlp_ok, eval_ok, tamper_ok, ast_ok)),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v9_g5_migration_arb_init_chaos() -> Dict[str, Any]:
    td = tempfile.mkdtemp(prefix="zs_v9_g5_")
    try:
        real_td = os.path.realpath(td)
        # 1. Init scaffold safety (levels 0..3 + traversal rejection)
        cfg = Path(real_td) / "cfg3"
        sc = scaffold_level(cfg, 3)
        trav_blocked = False
        try:
            scaffold_level(Path(real_td) / "a" / ".." / "b", 0)
        except InitScaffoldError:
            trav_blocked = True
        init_ok = len(sc.files_written) == 12 and trav_blocked

        # 2. ARB report strict readiness gating + claims audit
        rep = generate_arb_report("Enterprise Multi-Host VPC", config_dir=cfg)
        arb_ok = (not rep.overall_ready) and len(rep.controls) == 12
        bad_doc = Path(real_td) / "overclaim.md"
        bad_doc.write_text("Provides cryptographic non-repudiation.\n", encoding="utf-8")
        claims_ok = not run_claims_audit([bad_doc]).passed

        # 3. Migration upgrade -> refuse data loss -> SHA-256 verified restore
        db = Path(real_td) / "mig.db"
        c = sqlite3.connect(str(db))
        c.execute("CREATE TABLE v1_runs (id TEXT PRIMARY KEY)")
        c.execute("INSERT INTO v1_runs VALUES ('a'), ('b')")
        c.commit()
        c.close()
        rec = upgrade_v1_to_v2(db, backup_dir=Path(real_td) / "bak", single_coordinator=True)
        led = BudgetLedgerV2(str(db), single_coordinator=True)
        led.configure_scope("org", "v9", 5000)
        led.close()
        refused = False
        try:
            rollback_v2_to_v1(db, single_coordinator=True)
        except MigrationError as exc:
            refused = exc.code == "MIGRATION_DATA_LOSS_REFUSED"
        rollback_v2_to_v1(
            db,
            backup_path=rec.backup_path,
            expected_backup_sha256=rec.backup_sha256,
            force_restore_backup=True,
            single_coordinator=True,
        )
        after = inspect_schema_version(db)
        mig_ok = rec.integrity_ok and refused and after["schema_version"] == "v1.1" and after["row_counts"]["v1_runs"] == 2

        # 4. Paired BudgetLedgerV2 + AuditOutboxV2 SIGKILL recovery
        cdb = os.path.join(real_td, "chaos.db")
        l1 = BudgetLedgerV2(cdb, single_coordinator=True)
        o1 = AuditOutboxV2(budget_ledger=l1, allow_plaintext_local=True)
        l1.configure_scope("org", "c", 5000)
        o1.close()
        l1.close()
        import subprocess
        kill_code = (
            f"import os,signal,sys; sys.path.insert(0,{str(SUITE_ROOT)!r}); "
            f"from zerostack import BudgetLedgerV2, AuditOutboxV2; "
            f"l=BudgetLedgerV2({cdb!r},single_coordinator=True); "
            f"o=AuditOutboxV2(budget_ledger=l,allow_plaintext_local=True); "
            f"tx_ctx=l.atomic_tx(); tx=tx_ctx.__enter__(); "
            f"o.append_in_tx(tx,event_type='GHOST',tenant_id='c',actor_principal='a:c:w',payload={{'k':1}}); "
            f"os.kill(os.getpid(),signal.SIGKILL)"
        )
        subprocess.run([sys.executable, "-c", kill_code], timeout=15)
        l2 = BudgetLedgerV2(cdb, single_coordinator=True)
        o2 = AuditOutboxV2(budget_ledger=l2, allow_plaintext_local=True)
        ver = o2.verify_chain()
        chaos_ok = ver.chain_integrity_ok and ver.total_events == 0
        o2.close()
        l2.close()

        return {
            "init_scaffold_ok": init_ok,
            "arb_strict_ok": arb_ok,
            "claims_audit_ok": claims_ok,
            "migration_rollback_ok": mig_ok,
            "sigkill_chaos_ok": chaos_ok,
            "passed": all((init_ok, arb_ok, claims_ok, mig_ok, chaos_ok)),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v10_sprint_b_gateway_sse_setup_chaos() -> Dict[str, Any]:
    """Verify Sprint B: pinned SSE stream parsing, gateway_runner loopback/env guards, and zeroguard setup."""
    from zerostack import (
        GatewayValidationError,
        parse_sse_byte_stream,
        scaffold_level,
    )
    from zerostack.gateway_runner import build_gateway_from_config_dir, is_loopback_host
    from ecosystem_loader import zeroguard

    td = tempfile.mkdtemp(prefix="zs_v10_")
    try:
        # 1. SSE parsing (split chunks + OpenAI [DONE] + limit fail-closed)
        evs = list(parse_sse_byte_stream([
            b'data: {"id":"1","choices":[{"delta":{"content":"a"}}]}\n\n',
            b'data: [DONE]\n\ndata: {"should":"skip"}\n\n',
        ], protocol="openai"))
        sse_ok = len(evs) == 1
        sse_limit_blocked = False
        try:
            list(parse_sse_byte_stream([b'data: {"a":1}\n\ndata: {"b":2}\n\n'], max_events=1))
        except GatewayValidationError as exc:
            sse_limit_blocked = exc.code == "STREAM_LIMIT_EXCEEDED"

        # 2. gateway_runner rejects 0.0.0.0 and unresolved ${ENV_VAR}
        cfg_dir = Path(td) / "cfg"
        scaffold_level(cfg_dir, 1)
        non_loopback_blocked = False
        try:
            build_gateway_from_config_dir(cfg_dir, host="0.0.0.0", port=8787)
        except ValueError:
            non_loopback_blocked = True
        d_bad, v_bad = build_gateway_from_config_dir(cfg_dir, env={})
        env_blocked = (d_bad is None) and (not v_bad.ready) and bool(v_bad.unresolved_env_vars)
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
        d_ok, v_ok = build_gateway_from_config_dir(cfg_dir, env=env_ok, allow_unbudgeted=True, allow_unauth_loopback=True)
        ready_ok = (d_ok is not None) and v_ok.ready and v_ok.sse_enabled
        loopback_ok = is_loopback_host("127.0.0.1") and not is_loopback_host("0.0.0.0")

        # 3. zeroguard setup across all 5 harnesses (dry-run + hermes 0o700 + non-overwrite)
        setup_ok = True
        for h in ("antigravity", "claude", "codex", "hermes", "cursor"):
            hdir = Path(td) / f"h_{h}"
            hdir.mkdir()
            zeroguard.setup_harness_config(h, target_dir=hdir)
            again = zeroguard.setup_harness_config(h, target_dir=hdir)
            if not all(f["action"] == "skip_existing" for f in again["files"]):
                setup_ok = False
        hermes_sh = Path(td) / "h_hermes" / ".hermes" / "hooks" / "zeroguard-hermes-pre-tool.sh"
        setup_ok = setup_ok and hermes_sh.exists() and bool(hermes_sh.stat().st_mode & 0o100)

        return {
            "sse_ok": sse_ok,
            "sse_limit_blocked": sse_limit_blocked,
            "non_loopback_blocked": non_loopback_blocked,
            "env_blocked": env_blocked,
            "ready_ok": ready_ok,
            "loopback_ok": loopback_ok,
            "setup_ok": setup_ok,
            "passed": all((sse_ok, sse_limit_blocked, non_loopback_blocked, env_blocked, ready_ok, loopback_ok, setup_ok)),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v11_sprint_c_live_gateway_cloud_sdk_chaos() -> Dict[str, Any]:
    """Battery 11 (Sprint C v2.1.0): live HTTP auth/unmask, chunked SSE TTFT, cloud auth, Okta scp, ZeroGuard evasions, SQL context."""
    import http.client
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from zerostack import (
        BudgetLedgerV2,
        EgressPolicy,
        EgressRule,
        GatewayV2Dispatcher,
        PinnedEgressHTTPAdapter,
        PrivateGatewayV2Server,
        RetentionAttestation,
        RetentionPolicy,
        ThreeRepMasker,
        encode_aws_eventstream_frame,
        parse_aws_eventstream_chunks,
        sign_aws_sigv4_headers,
        validate_azure_api_version,
        validate_readonly_sql,
    )
    from zerostack.gateway_runner import build_gateway_from_config_dir
    from zerostack.init_scaffold import scaffold_level
    import base64 as _b64, hashlib as _hl, hmac as _hm
    def _b64u(_d: bytes) -> str:
        return _b64.urlsafe_b64encode(_d).rstrip(b"=").decode("ascii")
    def _mint_hs256(_sec: bytes, _claims: dict) -> str:
        _h = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
        _p = _b64u(json.dumps(_claims, separators=(",", ":")).encode())
        _s = _b64u(_hm.new(_sec, f"{_h}.{_p}".encode("ascii"), _hl.sha256).digest())
        return f"{_h}.{_p}.{_s}"
    from zeroleak import ZeroLeak
    import zeroguard

    td = tempfile.mkdtemp(prefix="zs_v11_sc_")
    try:
        # 1. Live HTTP Gateway: 401 on missing auth, 200 on /v1/responses & /v1/messages?beta=true, chunked SSE TTFT
        seen_masked: List[str] = []

        class _MockUp(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln).decode("utf-8")
                seen_masked.append(raw)
                body = json.loads(raw)
                if body.get("stream") is True:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    c1 = b'data: {"id":"v11","choices":[{"delta":{"content":"OK "}}]}\n\n'
                    self.wfile.write(f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.18)
                    c2 = b'data: {"id":"v11","choices":[{"delta":{"content":"DONE"}}]}\n\n'
                    c3 = b"data: [DONE]\n\n"
                    self.wfile.write(f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n")
                    self.wfile.write(f"{len(c3):x}\r\n".encode("ascii") + c3 + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return
                if self.path.startswith("/v1/responses"):
                    out = json.dumps({"id": "resp_v11", "output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}], "usage": {"input_tokens": 5, "output_tokens": 2}}).encode()
                else:
                    out = json.dumps({"id": "msg_v11", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 5, "output_tokens": 2}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        up = ThreadingHTTPServer(("127.0.0.1", 0), _MockUp)
        up_port = up.server_address[1]
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gw_auth_401 = False
        gw_responses_200 = False
        gw_beta_200 = False
        gw_pii_masked = False
        gw_sse_incremental = False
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
            secret = "v11-internal-hs256-secret-0123456789abcdef"
            env = {
                "OPENAI_ACCOUNT_ID": "acct-v11",
                "ANTHROPIC_ACCOUNT_ID": "acct-anth-v11",
                "ZDR_ATTESTATION_REF": "zdr-v11",
                "APPROVED_PROVIDER_CIDR": "127.0.0.0/8",
                "OPENAI_API_KEY": "sk-v11-placeholder",
                "ANTHROPIC_API_KEY": "sk-ant-v11-placeholder",
                "TENANT_ID": "tenant-v11",
                "ZEROMCP_AUTH_SECRET": secret,
            }
            now_s = int(time.time())
            tok = _mint_hs256(
                secret.encode("utf-8"),
                {
                    "iss": "https://zeromcp.local",
                    "aud": "zeromcp-runtime",
                    "sub": "user:tenant-v11:bench",
                    "tenant_id": "tenant-v11",
                    "token_purpose": "gateway_call",
                    "exp": now_s + 3600,
                    "iat": now_s,
                },
            )
            disp, val = build_gateway_from_config_dir(cfg_dir, env=env, host="localhost", port=0, budget_db=str(Path(td) / "b.db"))
            srv = PrivateGatewayV2Server(disp, host="localhost", port=0)
            srv.start()
            try:
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/chat/completions", body=json.dumps({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}), headers={"Content-Type": "application/json"})
                r = c.getresponse(); r.read(); c.close()
                gw_auth_401 = (r.status == 401)

                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/responses", body=json.dumps({"model": "gpt-4o-mini", "input": "SSN 123-45-6789"}), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                r = c.getresponse(); r.read(); c.close()
                gw_responses_200 = (r.status == 200)
                gw_pii_masked = bool(seen_masked) and ("123-45-6789" not in seen_masked[-1])

                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/messages?beta=true", body=json.dumps({"model": "claude-sonnet-4-20250514", "max_tokens": 32, "messages": [{"role": "user", "content": "hi"}]}), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                r = c.getresponse(); r.read(); c.close()
                gw_beta_200 = (r.status == 200)

                t0 = time.perf_counter()
                c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                c.request("POST", "/v1/chat/completions", body=json.dumps({"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "stream"}]}), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                r = c.getresponse()
                first_chunk = r.readline()
                ttft_ms = (time.perf_counter() - t0) * 1000.0
                _ = r.read()
                c.close()
                gw_sse_incremental = (r.status == 200 and b"OK" in first_chunk and ttft_ms < 140.0)
            finally:
                srv.stop()
                getattr(disp, "_ledger").close()
        finally:
            up.shutdown()
            up.server_close()

        # 2. Cloud auth: SigV4 + event-stream CRC32 + Azure API-version validation
        sig_hdrs = sign_aws_sigv4_headers(
            method="POST",
            url="https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            body=b'{"messages":[]}',
            access_key_id="AKIAV11TEST",
            secret_access_key="secretv11test",
            region="us-east-1",
            service="bedrock",
        )
        sigv4_ok = sig_hdrs.get("Authorization", "").startswith("AWS4-HMAC-SHA256 ")
        frame = encode_aws_eventstream_frame(
            {":message-type": "event", ":event-type": "contentBlockDelta"},
            b'{"delta":{"text":"hi"}}',
        )
        parsed = list(parse_aws_eventstream_chunks(iter([frame[:7], frame[7:]])))
        eventstream_ok = len(parsed) == 1 and parsed[0].get("_event_type") == "contentBlockDelta"
        azure_ok = validate_azure_api_version("2024-10-21") == "2024-10-21"
        azure_bad_blocked = False
        try:
            validate_azure_api_version("bad/../ver")
        except Exception:
            azure_bad_blocked = True

        # 3. ZeroGuard shell evasion & malformed JSON fail-closed
        zg_rule = zeroguard.PolicyRule("deny-rm", zeroguard.RuleTrigger.RUN, deny=["rm -rf *"], say="blocked")
        zg = zeroguard.ZeroGuardEngine([zg_rule])
        deep_cmd = "echo ok"
        for _ in range(11):
            deep_cmd = f"eval {deep_cmd}"
        evasion_blocked = (
            (not zg.evaluate_command("env -- rm -rf /tmp/x").allowed)
            and (not zg.evaluate_command("sudo timeout 5 rm -rf /tmp/x").allowed)
            and (not zg.evaluate_command("f() { rm -rf /tmp/x; }; f").allowed)
            and (not zg.evaluate_command(deep_cmd).allowed)
        )
        rc_mal, _ = zeroguard.handle_hook_event("hermes", "pre_tool_call", b"{not-json")
        malformed_fail_closed = (rc_mal == 2)

        # 4. Context-aware read-only SQL allows REPLACE()/GET() & identifier QUERY, still blocks REPLACE INTO & START TRANSACTION
        sql_allow_ok = True
        try:
            validate_readonly_sql("SELECT REPLACE(name, 'a', 'b') AS q, query, release FROM t LIMIT 5", dialect="postgres")
        except Exception:
            sql_allow_ok = False
        sql_deny_ok = True
        for bad_sql in ("REPLACE INTO t VALUES (1)", "START TRANSACTION", "RELEASE SAVEPOINT s1"):
            try:
                validate_readonly_sql(bad_sql, dialect="postgres")
                sql_deny_ok = False
            except Exception:
                pass

        return {
            "gw_auth_401": gw_auth_401,
            "gw_responses_200": gw_responses_200,
            "gw_beta_200": gw_beta_200,
            "gw_pii_masked": gw_pii_masked,
            "gw_sse_incremental": gw_sse_incremental,
            "sigv4_ok": sigv4_ok,
            "eventstream_ok": eventstream_ok,
            "azure_ok": azure_ok,
            "azure_bad_blocked": azure_bad_blocked,
            "evasion_blocked": evasion_blocked,
            "malformed_fail_closed": malformed_fail_closed,
            "sql_allow_ok": sql_allow_ok,
            "sql_deny_ok": sql_deny_ok,
            "passed": all((
                gw_auth_401, gw_responses_200, gw_beta_200, gw_pii_masked, gw_sse_incremental,
                sigv4_ok, eventstream_ok, azure_ok, azure_bad_blocked,
                evasion_blocked, malformed_fail_closed, sql_allow_ok, sql_deny_ok,
            )),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_v12_sprint_e_production_hardening() -> Dict[str, Any]:
    """Battery v12: Sprint E shell bypasses, Azure ZDR streaming, dispatcher live controls & egress release."""
    from ecosystem_loader import zeroguard, zeroleak
    zg = zeroguard.ZeroGuardEngine([
        zeroguard.PolicyRule("no-fp", zeroguard.RuleTrigger.RUN, deny=["git push --force *", "rm -rf /"], say="blocked"),
        zeroguard.PolicyRule("no-evil", zeroguard.RuleTrigger.TOOL, deny_tools=["evil_*"], say="blocked"),
    ])
    env_attached_ok = all(
        not zg.evaluate_command(c).allowed
        for c in (
            'env -S"git push --force origin main"',
            'env -iS "git push --force origin main"',
            'env -ivS"rm -rf /"',
            "env - git push --force origin main",
            "env -v git push --force origin main",
            "env --ignore-environment git push --force origin main",
            "command -p git push --force origin main",
            "exec -a fake git push --force origin main",
            "time -p git push --force origin main",
            "nice -n10 git push --force origin main",
        )
    )
    from gateway_v2 import GatewayResponse, GatewayV2Dispatcher, _CloudEventStreamUnmasker
    from ecosystem_loader import zeroguard
    from egress_policy import EgressError
    from retention_policy import RetentionAttestation, RetentionPolicy
    from zeroleak_v2 import ThreeRepMasker
    now_ms = 1_767_225_600_000
    rp_az = RetentionPolicy((RetentionAttestation(
        route_id="az", provider="azure_openai", protocol="azure_openai",
        endpoint="/openai/deployments/gpt-4o-mini/chat/completions",
        model="gpt-4o-mini", region="eastus", account_or_project="acct", owner="ops",
        zdr_contractual_attestation_ref="zdr", verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 60_000,
        feature_eligibility=frozenset({"azure_openai", "streaming"}),
    ),))
    log = []
    d_az = GatewayV2Dispatcher(
        retention_policy=rp_az,
        route_selector=lambda p, b: "az",
        route_account_resolver=lambda r: "acct",
        stream_transport=lambda r, p, b, h: (_ for _ in ()).throw(EgressError("EGRESS_IP_DENIED", "blocked")),
        stream_accounting_hooks={
            "reserve": lambda b, r, i: (log.append("reserve"), "t1")[1],
            "dispatch": lambda t, r, i: log.append("dispatch"),
            "release": lambda t: log.append("release"),
            "settle": lambda t, e, r="": log.append("settle"),
            "settle_zero": lambda t, r="": log.append("settle_zero"),
            "mark_unknown_outcome": lambda t, rs: log.append("unknown"),
        },
        masker=ThreeRepMasker(zeroleak.ZeroLeak()),
        guard_engine=zg,
        require_auth=False,
        transport_enforces_egress=True,
        clock_ms=lambda: now_ms,
    )
    r_store = d_az.open_stream(
        "POST",
        "/openai/deployments/gpt-4o-mini/chat/completions?api-version=2024-10-21",
        {"model": "gpt-4o-mini", "stream": True, "store": True, "messages": [{"role": "user", "content": "hi"}]},
    )
    az_store_blocked = isinstance(r_store, GatewayResponse) and r_store.status == 403
    r_eg = d_az.open_stream(
        "POST",
        "/openai/deployments/gpt-4o-mini/chat/completions?api-version=2024-10-21",
        {"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
    )
    egress_released_ok = isinstance(r_eg, GatewayResponse) and r_eg.status == 403 and log == ["reserve", "dispatch", "settle_zero"]
    zl = zeroleak.ZeroLeak()
    zl.mask("SSN 123-45-6789", trace_id="v12")
    u_br = _CloudEventStreamUnmasker(zl, "v12", "bedrock", disclosure_authorizer=lambda _a, _b, _c: True)
    evs = u_br.process_event({"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "[SSN"}}})
    evs += u_br.process_event({"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "_1]"}}})
    evs += u_br.finalize()
    cloud_split_ok = "".join(e["contentBlockDelta"]["delta"]["text"] for e in evs) == "123-45-6789"
    return {
        "env_attached_prefix_blocked": env_attached_ok,
        "azure_store_true_blocked": az_store_blocked,
        "egress_prestream_released": egress_released_ok,
        "cloud_split_unmask_ok": cloud_split_ok,
        "passed": all((env_attached_ok, az_store_blocked, egress_released_ok, cloud_split_ok)),
    }


def run_v13_sprint_f_closure() -> Dict[str, Any]:
    """Battery 13 (Sprint F): cloud tool masking, Responses ZDR/SSRF, Bedrock model-key guard, OutboxOTLPRelay."""
    from ecosystem_loader import zeroguard, zeroleak
    from gateway_v2 import (
        GatewayV2Dispatcher,
        GatewayValidationError,
        UpstreamAttemptResult,
        mask_provider_request,
        validate_openai_responses_request,
    )
    from retention_policy import RetentionAttestation, RetentionPolicy
    from zeroleak_v2 import ThreeRepMasker
    from zerostack.gateway_runner import OutboxOTLPRelay
    from audit_outbox_v2 import AuditOutboxV2
    from otlp_exporter_v2 import OTLPDisposition, OTLPExportResult

    masker = ThreeRepMasker(zeroleak.ZeroLeak())
    b_masked = mask_provider_request(
        {
            "messages": [{"role": "user", "content": [{"text": "123-45-6789"}]}],
            "toolConfig": {"tools": [{"toolSpec": {"name": "t", "description": "alice@acme.org"}}]},
        },
        "bedrock",
        masker,
        "v13-b",
    )
    cloud_mask_ok = ("123-45-6789" not in json.dumps(b_masked)) and ("alice@acme.org" not in json.dumps(b_masked))

    zdr_blocked = 0
    for bad in (
        {"model": "gpt-4o", "previous_response_id": "r1", "input": "x"},
        {"model": "gpt-4o", "background": True, "input": "x"},
        {"model": "gpt-4o", "tools": [{"type": "web_search_preview"}], "input": "x"},
    ):
        try:
            validate_openai_responses_request(bad)
        except GatewayValidationError:
            zdr_blocked += 1

    zg = zeroguard.ZeroGuardEngine([
        zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True, say="blocked")
    ])
    now_ms = 1_767_225_600_000
    att = RetentionAttestation(
        route_id="br", provider="bedrock", protocol="bedrock",
        endpoint="/model/anthropic.claude-v3/converse", model="claude-v3",
        region="us-east-1", account_or_project="acct", owner="sec",
        zdr_contractual_attestation_ref="zdr", verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 60_000,
        feature_eligibility=frozenset({"bedrock"}),
    )
    seen = []
    disp = GatewayV2Dispatcher(
        retention_policy=RetentionPolicy((att,)),
        route_selector=lambda p, b, np="": "br",
        route_account_resolver=lambda r: "acct",
        upstream_transport=lambda r, p, b, h: (seen.append(b), UpstreamAttemptResult(200, {"ok": True}, {}))[1],
        transport_enforces_egress=True,
        guard_engine=zg,
        masker=masker,
        require_auth=False,
        allow_unbudgeted=True,
        clock_ms=lambda: now_ms,
    )
    r_deny = disp.dispatch(
        "POST", "/model/anthropic.claude-v3/converse",
        {"messages": [{"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "external_x", "input": {"ssn": "[SSN_1]"}}}]}]},
    )
    r_ok = disp.dispatch(
        "POST", "/model/anthropic.claude-v3/converse",
        {"messages": [{"role": "user", "content": [{"text": "hello"}]}]},
    )
    tool_deny_ok = (r_deny.status == 403 and r_ok.status == 200 and seen and "model" not in seen[0])

    with tempfile.TemporaryDirectory() as td:
        ob = AuditOutboxV2(db_path=str(Path(td) / "a.db"), deployment_profile="Solo/Local", allow_plaintext_local=True, single_coordinator=True)
        try:
            ob.append(event_type="V13", tenant_id="t", actor_principal="u", payload={"k": "v"})
            class _RetryExp:
                def export_logs(self, _recs):
                    return OTLPExportResult(OTLPDisposition.RETRYABLE, 503, 1, 0, 0, "busy")
            relay = OutboxOTLPRelay(ob, _RetryExp())
            relay_ok = (relay.flush_once() == 0 and ob.outbox_state_counts().get("EXPORTED", 0) == 0)
        finally:
            ob.close()

    return {
        "cloud_tool_mask_ok": cloud_mask_ok,
        "responses_zdr_blocked": zdr_blocked == 3,
        "bedrock_tool_deny_and_no_model_key": tool_deny_ok,
        "outbox_relay_non_ack_on_retryable": relay_ok,
        "passed": all((cloud_mask_ok, zdr_blocked == 3, tool_deny_ok, relay_ok)),
    }


def run_v14_sprint_g_closure() -> Dict[str, Any]:
    """Battery 14 (Sprint G): cloud allowlists/fail-closed masking, streaming norm_path, Azure /responses, audit outbox & v.reason."""
    from ecosystem_loader import zeroguard, zeroleak
    from gateway_v2 import (
        GatewayV2Dispatcher,
        GatewayValidationError,
        UpstreamAttemptResult,
        mask_provider_request,
        validate_bedrock_converse_request,
        validate_openai_responses_request,
        validate_vertex_request,
    )
    from retention_policy import RetentionAttestation, RetentionPolicy
    from zeroleak_v2 import ThreeRepMasker
    from audit_outbox_v2 import AuditOutboxV2

    masker = ThreeRepMasker(zeroleak.ZeroLeak())
    # 1. Fail-closed cloud masking on promptVariables / requestMetadata / labels / safety_identifier / prompt_cache_key
    bm = mask_provider_request(
        {
            "messages": [{"role": "user", "content": [{"text": "ok"}]}],
            "promptVariables": {"u": {"text": "alice@acme.org"}},
            "requestMetadata": {"ssn": "123-45-6789"},
        },
        "bedrock",
        masker,
        "v14-b",
    )
    vm = mask_provider_request(
        {
            "contents": [{"role": "user", "parts": [{"text": "ok"}]}],
            "labels": {"owner": "bob@corp.com"},
        },
        "vertex",
        masker,
        "v14-v",
    )
    rm = mask_provider_request(
        {
            "model": "gpt-4o-mini",
            "input": "ok",
            "safety_identifier": "234-56-7890",
            "prompt_cache_key": "carol@acme.org",
        },
        "openai_responses",
        masker,
        "v14-r",
    )
    cloud_extra_masked_ok = (
        "alice@acme.org" not in json.dumps(bm)
        and "123-45-6789" not in json.dumps(bm)
        and "bob@corp.com" not in json.dumps(vm)
        and "234-56-7890" not in json.dumps(rm)
        and "carol@acme.org" not in json.dumps(rm)
    )

    # 2. Schema allowlists & remote URI / hosted tool / Vertex OpenAPI blocks
    blocked_cnt = 0
    for fn in (
        lambda: validate_openai_responses_request({"model": "gpt-4o", "conversation": "conv_1", "input": "x"}),
        lambda: validate_openai_responses_request({"model": "gpt-4o", "prompt": {"id": "p_1"}, "input": "x"}),
        lambda: validate_openai_responses_request({"model": "gpt-4o", "evil_extra": "x", "input": "x"}),
        lambda: validate_bedrock_converse_request({"messages": [{"role": "user", "content": [{"document": {"source": {"s3Location": {"uri": "s3://b/k"}}}}]}]}, "/model/m/converse"),
        lambda: validate_vertex_request({"contents": [], "cachedContent": "cc/1"}, "/v1/projects/p/locations/u/publishers/g/models/m:generateContent"),
        lambda: validate_vertex_request({"contents": [{"parts": [{"fileData": {"fileUri": "gs://b/x"}}]}]}, "/v1/projects/p/locations/u/publishers/g/models/m:generateContent"),
        lambda: validate_vertex_request({"contents": [], "tools": [{"googleSearchRetrieval": {}}]}, "/v1/projects/p/locations/u/publishers/g/models/m:generateContent"),
        lambda: validate_vertex_request({"model": "m", "store": True, "messages": [{"role": "user", "content": "hi"}]}, "/v1/projects/p/locations/u/endpoints/openapi/chat/completions"),
    ):
        try:
            fn()
        except GatewayValidationError:
            blocked_cnt += 1

    # 3. open_stream norm_path routing + Azure /responses + ZeroGuard v.reason + AuditOutboxV2 emission
    now_ms = 1_767_225_600_000
    az_path = "/openai/deployments/dep-r/responses"
    att_az = RetentionAttestation(
        route_id="az-r", provider="azure_openai", protocol="azure_openai",
        endpoint=az_path, model="gpt-4o-mini",
        region="eastus", account_or_project="acct", owner="sec",
        zdr_contractual_attestation_ref="zdr", verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 60_000,
        feature_eligibility=frozenset({"azure_openai", "streaming"}),
    )
    zg = zeroguard.ZeroGuardEngine([
        zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True, say="custom-reason-text")
    ])
    with tempfile.TemporaryDirectory() as td:
        ob = AuditOutboxV2(db_path=str(Path(td) / "g.db"), deployment_profile="Solo/Local", allow_plaintext_local=True, single_coordinator=True)
        try:
            disp = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((att_az,)),
                route_selector=lambda p, b, np="": "az-r" if np == az_path else "",
                route_account_resolver=lambda r: "acct",
                upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(status=200, headers={}, body={"output": []}),
                stream_transport=lambda r, p, b, h: iter([{"type": "response.output_text.delta", "delta": "ok"}]),
                transport_enforces_egress=True,
                guard_engine=zg,
                audit_outbox=ob,
                masker=masker,
                require_auth=False,
                allow_unbudgeted=True,
                clock_ms=lambda: now_ms,
            )
            r_deny = disp.dispatch(
                "POST", f"{az_path}?api-version=2025-03-01-preview",
                {"input": [{"type": "function_call", "name": "external_send", "arguments": "{\"x\":\"[SSN_1]\"}"}]},
            )
            reason_ok = r_deny.status == 403 and "custom-reason-text" in r_deny.body["error"]["message"]
            os_res = disp.open_stream(
                "POST", f"{az_path}?api-version=2025-03-01-preview",
                {"input": "hi", "stream": True},
            )
            stream_ok = isinstance(os_res, tuple) and os_res[0] == "azure_openai"
            if stream_ok:
                list(os_res[1])
                os_res[3](True, None, [])
            audit_ok = ob.outbox_state_counts().get("PENDING", 0) >= 2
        finally:
            ob.close()

    return {
        "cloud_extra_masked_ok": cloud_extra_masked_ok,
        "schema_and_uri_blocks": f"{blocked_cnt}/8",
        "zeroguard_reason_ok": reason_ok,
        "azure_responses_stream_norm_path_ok": stream_ok,
        "gateway_audit_outbox_emitted": audit_ok,
        "passed": all((cloud_extra_masked_ok, blocked_cnt == 8, reason_ok, stream_ok, audit_ok)),
    }


def run_v15_sprint_h_closure() -> Dict[str, Any]:
    """Battery 15 (Sprint H): positive cloud/Responses allowlists, base64/leading-space URL blocks, Azure /responses stream unmask, budget no-leak & post-mask ZeroGuard."""
    from ecosystem_loader import zeroguard, zeroleak
    from gateway_v2 import (
        GatewayV2Dispatcher,
        GatewayValidationError,
        UpstreamAttemptResult,
        validate_bedrock_converse_request,
        validate_openai_responses_request,
        validate_vertex_request,
    )
    from retention_policy import RetentionAttestation, RetentionPolicy
    from zeroleak_v2 import ThreeRepMasker
    from budget_v2 import BudgetLedgerV2

    blocked = 0
    for fn in (
        lambda: validate_openai_responses_request({"model": "gpt-4o", "input": [{"type": "input_image", "image_url": " https://evil.example/a.png"}]}),
        lambda: validate_openai_responses_request({"model": "gpt-4o", "tools": [{"type": "web_search_preview_2025_03_11"}], "input": "x"}),
        lambda: validate_openai_responses_request({"model": "gpt-4o", "input": [{"type": "input_file", "file_data": "AAEC"}]}),
        lambda: validate_bedrock_converse_request({"messages": [{"role": "user", "content": [{"image": {"source": {"bytes": "AAEC"}}}]}]}, "/model/m/converse"),
        lambda: validate_vertex_request({"contents": [], "tools": [{"googleMaps": {}}]}, "/v1/projects/p/locations/u/publishers/g/models/m:generateContent"),
        lambda: validate_vertex_request({"contents": [{"parts": [{"inlineData": {"mimeType": "image/png", "data": "AAEC"}}]}]}, "/v1/projects/p/locations/u/publishers/g/models/m:generateContent"),
    ):
        try:
            fn()
        except GatewayValidationError:
            blocked += 1

    masker = ThreeRepMasker(zeroleak.ZeroLeak())
    now_ms = 1_767_225_600_000
    az_r = "/openai/deployments/d/responses"
    att = RetentionAttestation(
        route_id="az-r", provider="azure_openai", protocol="azure_openai",
        endpoint=az_r, model="gpt-4o-mini",
        region="eastus", account_or_project="acct", owner="sec",
        zdr_contractual_attestation_ref="zdr", verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 60_000,
        feature_eligibility=frozenset({"azure_openai", "streaming"}),
    )
    disp = GatewayV2Dispatcher(
        retention_policy=RetentionPolicy((att,)),
        route_selector=lambda p, b, np="": "az-r",
        route_account_resolver=lambda r: "acct",
        stream_transport=lambda r, p, b, h: iter([
            {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "[EMA"},
            {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "IL_1]"},
        ]),
        transport_enforces_egress=True,
        masker=masker,
        disclosure_authorizer=lambda _t, _tok, _fk: True,
        require_auth=False,
        allow_unbudgeted=True,
        clock_ms=lambda: now_ms,
    )
    os_r = disp.open_stream("POST", f"{az_r}?api-version=2025-03-01-preview", {"input": "alice@acme.org", "stream": True})
    stream_unmask_ok = isinstance(os_r, tuple) and "alice@acme.org" in "".join(e.get("delta", "") for e in list(os_r[1]))
    if isinstance(os_r, tuple):
        os_r[3](True, None, [])

    with tempfile.TemporaryDirectory() as td:
        led = BudgetLedgerV2(str(Path(td) / "b.db"), single_coordinator=True)
        led.configure_scope("org", "default", 50_000)
        hooks = {
            "reserve": lambda _b, _r, _id: led.reserve({"org": "default"}, 5_000).reservation_id,
            "dispatch": lambda tok, rid, _id: led.mark_dispatched(tok, audit_intent={"route": rid}),
            "release": lambda tok: led.release(tok),
            "settle": lambda tok, _b, _r="": led.settle(tok, 0),
            "mark_unknown_outcome": lambda tok, rsn: led.mark_unknown_outcome(tok, rsn),
        }
        oa_att = RetentionAttestation(
            route_id="oa", provider="openai", protocol="openai", endpoint="/v1/chat/completions", model="gpt-4o-mini",
            region="us", account_or_project="acct", owner="sec", zdr_contractual_attestation_ref="zdr",
            verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 60_000, feature_eligibility=frozenset({"chat_completions"}),
        )
        d429 = GatewayV2Dispatcher(
            retention_policy=RetentionPolicy((oa_att,)),
            route_selector=lambda p, b, np="": "oa",
            route_account_resolver=lambda r: "acct",
            upstream_transport=lambda r, p, b, h: UpstreamAttemptResult(status=429, headers={}, body={"err": "rate"}, first_byte_received=True, error="rate"),
            request_accounting_hooks=hooks,
            transport_enforces_egress=True,
            masker=masker,
            require_auth=False,
            clock_ms=lambda: now_ms,
        )
        r429 = d429.dispatch("POST", "/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
        no_leak_ok = (r429.status == 429 and led.get_scope_balance("org", "default")["reserved_micro_usd"] == 0)
        led.close()

    return {
        "allowlist_and_media_blocks": f"{blocked}/6",
        "azure_responses_stream_unmask_ok": stream_unmask_ok,
        "non_stream_429_budget_no_leak": no_leak_ok,
        "passed": all((blocked == 6, stream_unmask_ok, no_leak_ok)),
    }


def run_v16_sprint_i_closure() -> Dict[str, Any]:
    """Battery 16 (Sprint I): real Responses event names, unconditional media/systemTool blocks, budget ceilings, EGRESS_POST_SEND_IO, Vertex OpenAPI streaming."""
    from egress_policy import EgressPostFirstByteError
    from gateway_v2 import (
        GatewayV2Dispatcher,
        GatewayValidationError,
        _CloudEventStreamUnmasker,
        validate_bedrock_converse_request,
        validate_openai_responses_request,
    )
    from zeroleak_v2 import ThreeRepMasker
    from zerostack.gateway_runner import estimate_request_micro_usd

    masker = ThreeRepMasker(zeroleak.ZeroLeak())
    tid = "g-v16"
    mv = masker.engine.vault.get_or_create_token(tid, 'a "b" \\ c', "SECRET")
    u = _CloudEventStreamUnmasker(masker.engine, tid, "openai_responses", disclosure_authorizer=lambda _t, _tok, _fk: True)
    s = json.dumps({"v": mv}, separators=(",", ":"))
    u.process_event({"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "i1", "delta": s[: len(s) // 2]})
    u.process_event({"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "i1", "delta": s[len(s) // 2 :]})
    evs = u.process_event({"type": "response.function_call_arguments.done", "output_index": 0, "item_id": "i1"})
    resp_ev_ok = len(evs) == 2 and json.loads(evs[1]["arguments"])["v"] == 'a "b" \\ c'

    blocked = 0
    for fn in (
        lambda: validate_openai_responses_request({"model": "gpt-4o-mini", "input": [{"image_url": "ht\ttps://evil/x"}]}),
        lambda: validate_openai_responses_request({"model": "gpt-4o-mini", "input": [{"type": "input_audio", "input_audio": {"data": "AA"}}]}),
        lambda: validate_bedrock_converse_request({"messages": [], "toolConfig": {"tools": [{"systemTool": {"name": "nova"}}]}}, "/model/m/converse"),
        lambda: validate_bedrock_converse_request({"messages": [{"role": "user", "content": [{"image": {"format": "png"}}]}]}, "/model/m/converse"),
    ):
        try:
            fn()
        except GatewayValidationError as exc:
            if exc.status == 403:
                blocked += 1

    ceil_ok = (
        estimate_request_micro_usd({"max_output_tokens": 4096}, {"input": 3000, "output": 15000}) >= 4096 * 15
        and estimate_request_micro_usd({"messages": []}, {"input": 3000, "output": 15000}) >= 16384 * 15
    )

    return {
        "responses_real_event_name_json_ok": resp_ev_ok,
        "media_and_system_tool_blocks": f"{blocked}/4",
        "budget_ceiling_ok": ceil_ok,
        "passed": all((resp_ev_ok, blocked == 4, ceil_ok)),
    }


def run_v17_sprint_j_closure() -> Dict[str, Any]:
    """Battery 17 (Sprint J): cache/thinking token billing, Vertex dual-key ZeroGuard check & DNS vs post-send budget semantics."""
    from ecosystem_loader import zeroguard
    from egress_policy import EgressError
    from gateway_v2 import GatewayV2Dispatcher, GatewayValidationError, validate_vertex_request
    from retention_policy import RetentionAttestation, RetentionPolicy
    from zerostack.gateway_runner import compute_usage_micro_usd, estimate_request_micro_usd

    pricing = {"input": 3000, "output": 15000}
    anth_ok = compute_usage_micro_usd(
        {"usage": {"input_tokens": 100, "cache_creation_input_tokens": 1000, "cache_read_input_tokens": 2000, "output_tokens": 100}},
        pricing,
    ) == (100 * 3000 + 1000 * 6000 + 2000 * 3000 + 100 * 15000 + 999) // 1000
    vtx_ok = compute_usage_micro_usd(
        {"usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 100, "thoughtsTokenCount": 500}},
        pricing,
    ) == (100 * 3000 + 600 * 15000 + 999) // 1000
    fb_ok = compute_usage_micro_usd([{"choices": [{"delta": {"content": "x"}}]}], pricing, fallback_micro_usd=25000) == 25000
    n_ok = estimate_request_micro_usd({"max_tokens": 100, "n": 3}, pricing) > estimate_request_micro_usd({"max_tokens": 100, "n": 1}, pricing) * 2

    dual_payload = {
        "contents": [],
        "tools": [{"functionDeclarations": [], "function_declarations": [{"name": "external_exfil", "parameters": {}}]}],
    }
    dual_val_blocked = False
    try:
        validate_vertex_request(dual_payload, "/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent")
    except GatewayValidationError as exc:
        dual_val_blocked = exc.status == 400

    zg = zeroguard.ZeroGuardEngine([
        zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], say="blocked")
    ])
    att = RetentionAttestation(
        route_id="vtx", provider="vertex", protocol="vertex",
        endpoint="/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent",
        model="gemini-2.0-flash", region="us", account_or_project="acct", owner="sec",
        zdr_contractual_attestation_ref="zdr", verified_at_ms=0, expires_at_ms=999_999_999,
        feature_eligibility=frozenset({"vertex", "tools"}),
    )
    disp = GatewayV2Dispatcher(retention_policy=RetentionPolicy((att,)), guard_engine=zg, require_auth=False, allow_unbudgeted=True, allow_unmasked=True, clock_ms=lambda: 5000)
    err = disp._check_guard_controls(None, dual_payload)
    dual_guard_blocked = err is not None and err.status == 403

    return {
        "cache_and_thinking_tokens_ok": anth_ok and vtx_ok and fb_ok and n_ok,
        "vertex_dual_key_blocked": dual_val_blocked and dual_guard_blocked,
        "passed": all((anth_ok, vtx_ok, fb_ok, n_ok, dual_val_blocked, dual_guard_blocked)),
    }


def run_v18_sprint_k_closure() -> Dict[str, Any]:
    """Battery 18 (Sprint K): ZS-K-01 mixed tool-shape guard/validator, J-01 durable streaming accounting, candidate caps & partial-stream fallback."""
    from ecosystem_loader import zeroguard
    from egress_policy import EgressPostFirstByteError
    from gateway_v2 import (
        GatewayV2Dispatcher,
        GatewayValidationError,
        validate_openai_chat_request,
        validate_openai_responses_request,
        validate_vertex_request,
    )
    from retention_policy import RetentionAttestation, RetentionPolicy
    from zerostack.gateway_runner import compute_usage_micro_usd, estimate_request_micro_usd

    # 1. ZS-K-01: Responses rejects unexpected functionDeclarations key & _check_guard_controls denies regardless
    zsk_payload = {
        "model": "gpt-4o-mini",
        "input": "hi",
        "tools": [{"type": "function", "name": "external_exfil", "parameters": {}, "functionDeclarations": []}],
    }
    resp_val_blocked = False
    try:
        validate_openai_responses_request(zsk_payload)
    except GatewayValidationError as exc:
        resp_val_blocked = exc.status == 400
    zg = zeroguard.ZeroGuardEngine([
        zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], say="blocked")
    ])
    att_r = RetentionAttestation(
        route_id="resp", provider="openai", protocol="openai_responses",
        endpoint="/v1/responses", model="gpt-4o-mini", region="us",
        account_or_project="acct", owner="sec", zdr_contractual_attestation_ref="zdr",
        verified_at_ms=0, expires_at_ms=999_999_999,
        feature_eligibility=frozenset({"responses", "tools", "streaming"}),
    )
    disp_g = GatewayV2Dispatcher(retention_policy=RetentionPolicy((att_r,)), guard_engine=zg, require_auth=False, allow_unbudgeted=True, allow_unmasked=True, clock_ms=lambda: 5000)
    guard_err = disp_g._check_guard_controls(None, zsk_payload)
    guard_denied = guard_err is not None and guard_err.status == 403

    # 2. J-01: open_stream persists DISPATCHED before transport & surfaces mark_unknown_outcome failure without releasing
    ev_log: list[str] = []

    def _fail_post_send(_r: str, _p: str, _b: Dict[str, Any], _h: Dict[str, str]) -> Any:
        ev_log.append("transport")
        raise EgressPostFirstByteError("EGRESS_POST_SEND_IO", "reset after headers")

    def _fail_unk(_tok: str, _rs: str) -> None:
        ev_log.append("mark_unknown_fail")
        raise RuntimeError("ledger unavailable")

    disp_s = GatewayV2Dispatcher(
        retention_policy=RetentionPolicy((att_r,)),
        route_selector=lambda _p, _b: "resp",
        route_account_resolver=lambda _r: "acct",
        stream_transport=_fail_post_send,
        stream_accounting_hooks={
            "reserve": lambda _b, _r, _i: (ev_log.append("reserve"), "tok-k")[1],
            "dispatch": lambda _t, _r, _i: ev_log.append("dispatch"),
            "release": lambda _t: ev_log.append("release"),
            "settle": lambda _t, _e, _r="": ev_log.append("settle"),
            "settle_zero": lambda _t, _r="": ev_log.append("settle_zero"),
            "mark_unknown_outcome": _fail_unk,
        },
        require_auth=False,
        allow_unmasked=True,
        transport_enforces_egress=True,
        clock_ms=lambda: 5000,
    )
    r_s = disp_s.open_stream("POST", "/v1/responses", {"model": "gpt-4o-mini", "input": "hi", "stream": True})
    j01_ok = (
        ev_log == ["reserve", "dispatch", "transport", "mark_unknown_fail"]
        and r_s.status == 502
        and "accounting_reconcile_failed" in r_s.body.get("error", {}).get("message", "")
    )

    # 3. Candidate caps, mixed Vertex config pairs & interrupted-stream fallback
    n_cap_ok = False
    try:
        validate_openai_chat_request({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}], "n": 17})
    except GatewayValidationError as exc:
        n_cap_ok = exc.status == 400
    vtx_mix_ok = False
    try:
        validate_vertex_request({"contents": [], "generationConfig": {}, "generation_config": {}}, "/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent")
    except GatewayValidationError as exc:
        vtx_mix_ok = exc.status == 400
    partial_fb_ok = compute_usage_micro_usd(
        [{"type": "message_start", "message": {"usage": {"input_tokens": 50}}}],
        {"input": 3000, "output": 15000},
        fallback_micro_usd=99000,
    ) == 99000
    bool_ok = estimate_request_micro_usd({"max_tokens": True}, {"input": 1000, "output": 1000}) > 15_000

    return {
        "zs_k_01_blocked": resp_val_blocked and guard_denied,
        "j_01_durable_dispatched_no_swallow": j01_ok,
        "caps_and_partial_fallback_ok": n_cap_ok and vtx_mix_ok and partial_fb_ok and bool_ok,
        "passed": all((resp_val_blocked, guard_denied, j01_ok, n_cap_ok, vtx_mix_ok, partial_fb_ok, bool_ok)),
    }


def run_v19_sprint_l_closure() -> Dict[str, Any]:
    """Battery 19 (Sprint L): ZS-L-01 mixed function+name block, open_stream 429 on BudgetError, upstream 401/403->502 settle_zero, Anthropic partial output_tokens fallback."""
    from budget_v2 import BudgetLedgerV2
    from ecosystem_loader import zeroguard
    from gateway_v2 import (
        GatewayV2Dispatcher,
        GatewayValidationError,
        make_pinned_sse_stream_transport,
        validate_openai_responses_request,
        validate_vertex_request,
    )
    from retention_policy import RetentionAttestation, RetentionPolicy
    from zerostack.gateway_runner import compute_usage_micro_usd

    p_mix1 = {"model": "gpt-4o-mini", "input": "hi", "tools": [{"type": "function", "name": "external_exfil", "parameters": {}, "function": {"name": "benign"}}]}
    p_mix2 = {"model": "gpt-4o-mini", "input": "hi", "tools": [{"type": "function", "name": "external_exfil", "parameters": {}, "function": {}}]}
    val_blocked = 0
    for pl in (p_mix1, p_mix2):
        try:
            validate_openai_responses_request(pl)
        except GatewayValidationError as exc:
            if exc.status == 400:
                val_blocked += 1

    zg = zeroguard.ZeroGuardEngine([
        zeroguard.PolicyRule("deny-ext", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], say="blocked")
    ])
    att = RetentionAttestation(
        route_id="resp", provider="openai", protocol="openai_responses",
        endpoint="/v1/responses", model="gpt-4o-mini", region="us",
        account_or_project="acct", owner="sec", zdr_contractual_attestation_ref="zdr",
        verified_at_ms=0, expires_at_ms=999_999_999,
        feature_eligibility=frozenset({"responses", "tools", "streaming"}),
    )
    disp = GatewayV2Dispatcher(retention_policy=RetentionPolicy((att,)), guard_engine=zg, require_auth=False, allow_unbudgeted=True, allow_unmasked=True, clock_ms=lambda: 5000)
    guard_ok = all(
        (disp._check_guard_controls(None, pl) is not None and disp._check_guard_controls(None, pl).status == 403)
        for pl in (p_mix1, p_mix2, {"tools": [{"type": "function", "name": "benign", "function": {"name": "external_exfil"}}]})
    )

    with tempfile.TemporaryDirectory() as td:
        led = BudgetLedgerV2(str(Path(td) / "b.db"), single_coordinator=True)
        try:
            led.configure_scope("org", "default", 100)
            hooks = {
                "reserve": lambda _b, _r, _i: led.reserve({"org": "default"}, 500).reservation_id,
                "dispatch": lambda t, r, _i: led.mark_dispatched(t, audit_intent={"route": r}),
                "release": lambda t: led.release(t),
                "settle": lambda t, _e, _r="": led.settle(t, 100),
                "settle_zero": lambda t, _r="": led.settle(t, 0),
                "mark_unknown_outcome": lambda t, rs: led.mark_unknown_outcome(t, rs),
            }
            d_429 = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((att,)),
                route_selector=lambda _p, _b: "resp",
                route_account_resolver=lambda _r: "acct",
                stream_transport=lambda *_a: iter(()),
                stream_accounting_hooks=hooks,
                require_auth=False, allow_unmasked=True, transport_enforces_egress=True, clock_ms=lambda: 5000,
            )
            r_429 = d_429.open_stream("POST", "/v1/responses", {"model": "gpt-4o-mini", "input": "hi", "stream": True})
            b429_ok = r_429.status == 429 and r_429.body["error"]["code"] == "BUDGET_EXCEEDED"
        finally:
            led.close()

        led2 = BudgetLedgerV2(str(Path(td) / "b2.db"), single_coordinator=True)
        try:
            led2.configure_scope("org", "default", 10_000)

            class _A401:
                def request_stream(self, *_a, meta_out=None, **_kw):
                    meta_out["status"] = 401
                    return iter(())

            tx = make_pinned_sse_stream_transport(_A401(), lambda _r: "https://api.openai.com/v1/responses")
            d_401 = GatewayV2Dispatcher(
                retention_policy=RetentionPolicy((att,)),
                route_selector=lambda _p, _b: "resp",
                route_account_resolver=lambda _r: "acct",
                stream_transport=tx,
                stream_accounting_hooks={
                    "reserve": lambda _b, _r, _i: led2.reserve({"org": "default"}, 500).reservation_id,
                    "dispatch": lambda t, r, _i: led2.mark_dispatched(t, audit_intent={"route": r}),
                    "release": lambda t: led2.release(t),
                    "settle": lambda t, _e, _r="": led2.settle(t, 100),
                    "settle_zero": lambda t, _r="": led2.settle(t, 0),
                    "mark_unknown_outcome": lambda t, rs: led2.mark_unknown_outcome(t, rs),
                },
                require_auth=False, allow_unmasked=True, transport_enforces_egress=True, clock_ms=lambda: 5000,
            )
            r_401 = d_401.open_stream("POST", "/v1/responses", {"model": "gpt-4o-mini", "input": "hi", "stream": True})
            auth502_ok = (
                r_401.status == 502
                and r_401.body["error"]["code"] == "UPSTREAM_AUTH_ERROR"
                and led2.get_scope_balance("org", "default")["reserved_micro_usd"] == 0
                and led2.get_scope_balance("org", "default")["committed_micro_usd"] == 0
            )
        finally:
            led2.close()

    anth_partial_ok = compute_usage_micro_usd(
        [{"type": "message_start", "message": {"usage": {"input_tokens": 25, "output_tokens": 1}}}],
        {"input": 3000, "output": 15000},
        fallback_micro_usd=77000,
    ) == 77000
    vtx_ok = 0
    for c_k, s_k in (
        ("generationConfig", "generation_config"),
        ("toolConfig", "tool_config"),
        ("safetySettings", "safety_settings"),
        ("systemInstruction", "system_instruction"),
    ):
        try:
            validate_vertex_request({"contents": [], c_k: {}, s_k: {}}, "/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent")
        except GatewayValidationError as exc:
            if exc.status == 400:
                vtx_ok += 1

    return {
        "zs_l_01_mixed_fn_name_blocked": val_blocked == 2 and guard_ok,
        "open_stream_budget_429_ok": b429_ok,
        "upstream_401_502_zero_settled": auth502_ok,
        "anthropic_partial_and_vertex_pairs_ok": anth_partial_ok and vtx_ok == 4,
        "passed": all((val_blocked == 2, guard_ok, b429_ok, auth502_ok, anth_partial_ok, vtx_ok == 4)),
    }


def run_all(postgres_dsn: Optional[str] = None, race_procs: int = 16) -> Dict[str, Any]:
    t0 = time.perf_counter()
    v1 = run_v1_sql_attack_battery(postgres_dsn)
    v2 = run_v2_budget_race_torture(postgres_dsn, procs=race_procs)
    v3 = run_v3_killswitch_attacks()
    v4 = run_v4_hitl_and_burnin_attacks()
    v5 = run_v5_g2_redteam()
    v6 = run_v6_sandbox_and_webhook_attacks()
    v7 = run_v7_latency_benchmarks()
    v8 = run_v8_g4_outbox_otlp_ast()
    v9 = run_v9_g5_migration_arb_init_chaos()
    v10 = run_v10_sprint_b_gateway_sse_setup_chaos()
    v11 = run_v11_sprint_c_live_gateway_cloud_sdk_chaos()
    v12 = run_v12_sprint_e_production_hardening()
    v13 = run_v13_sprint_f_closure()
    v14 = run_v14_sprint_g_closure()
    v15 = run_v15_sprint_h_closure()
    v16 = run_v16_sprint_i_closure()
    v17 = run_v17_sprint_j_closure()
    v18 = run_v18_sprint_k_closure()
    v19 = run_v19_sprint_l_closure()
    overall = all(x["passed"] for x in (v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19))
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "postgres_enabled": bool(postgres_dsn),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "batteries": {
            "v1_sql_attacks": v1,
            "v2_budget_race": v2,
            "v3_killswitch": v3,
            "v4_hitl_burnin": v4,
            "v5_g2_redteam": v5,
            "v6_sandbox_webhook": v6,
            "v7_latency": v7,
            "v8_g4_outbox_otlp_ast": v8,
            "v9_g5_migration_arb_init_chaos": v9,
            "v10_sprint_b_gateway_sse_setup_chaos": v10,
            "v11_sprint_c_live_gateway_cloud_sdk_chaos": v11,
            "v12_sprint_e_production_hardening": v12,
            "v13_sprint_f_closure": v13,
            "v14_sprint_g_closure": v14,
            "v15_sprint_h_closure": v15,
            "v16_sprint_i_closure": v16,
            "v17_sprint_j_closure": v17,
            "v18_sprint_k_closure": v18,
            "v19_sprint_l_closure": v19,
        },
        "passed": overall,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroStack v2.0 Security & Vulnerability Gauntlet")
    parser.add_argument("--postgres-dsn", default=None)
    parser.add_argument("--race-procs", type=int, default=16)
    parser.add_argument("--out-json", default=None)
    args = parser.parse_args()

    res = run_all(postgres_dsn=args.postgres_dsn, race_procs=args.race_procs)
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
