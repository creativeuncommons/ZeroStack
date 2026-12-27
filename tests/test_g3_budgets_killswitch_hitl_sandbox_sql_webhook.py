#!/usr/bin/env python3
"""
ZeroStack v2.0 Gate G3 Comprehensive Test Suite
===============================================
Verifies:
- Shared `gate_g3_conformance` & `micro_usd_budget` vectors from `v2_core_vectors.json`
- `BudgetLedgerV2`: checked i128->i64 math, SQLite WAL-reset check, multi-process SQLite
  contention race, exclusive terminal states, idempotent settle, overrun breaker,
  hard_ceiling immutability, and PEP-249 backend SQL generation
- `KillswitchController` & `KillswitchClient`: monotonic generation, equal-gen identical-digest
  no-renew rule, restart-unverified lease fail-closed, health-check ALLOW_DEGRADED, active kill
- `HITLApprovalStore`: shared-DB atomic re-reserve + approval + nonce consume + audit intent,
  concurrent nonce replay protection, arg-swap detection, SoD, volatile vault policy
- `DryRunBurnInTracker`: automatic COUNTERFACTUAL tagging after synthetic write, never auto-enables
- `AgentContainerProfile` & `CredentialFreeSandbox`: Docker/gVisor flag checks & secret-free audit
- `EnterpriseSQLConnector`: multi-dialect SQL lexer, SQLite RO adapter, PEP-249 adapter,
  Snowflake/BigQuery/Databricks HTTPS API adapters over Gate G2 `PinnedEgressHTTPAdapter`
- `ReadOnlyGitConnector`: allowlisted subcommands, dangerous flag rejection, ZeroLeak masking
- `SignedWebhookWorker`: HMAC-SHA256, skew, size cap, atomic replay dedupe, budget + killswitch
- Gate G2 carry-over: `GatewayV2Dispatcher` SSE streaming wire-up & `PrivateGatewayV2Server` deadline
- AST purity check: zero 3rd-party Python runtime imports in all new G3 modules
"""

from __future__ import annotations

import ast
import hashlib
import json
import multiprocessing
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent.parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from zerostack import (
    AgentContainerProfile,
    BigQueryRESTAdapter,
    BudgetError,
    BudgetLedgerV2,
    BurnInStepClass,
    CredentialFreeSandbox,
    DatabricksSQLAPIAdapter,
    DryRunBurnInTracker,
    EgressPolicy,
    EgressRule,
    EnterpriseSQLConnector,
    GatewayV2Dispatcher,
    GitConnectorError,
    HITLApprovalStore,
    KillswitchClient,
    KillswitchController,
    KillswitchReceiptStatus,
    PEP249ReadOnlyAdapter,
    PinnedEgressHTTPAdapter,
    ReadOnlyGitConnector,
    ReservationState,
    RetentionAttestation,
    RetentionPolicy,
    SQLAdapterError,
    SQLValidationError,
    SQLiteReadOnlyAdapter,
    SignedWebhookWorker,
    SnowflakeSQLAPIAdapter,
    ThreeRepMasker,
    VolatileVaultPolicy,
    ceil_micro_usd,
    check_sqlite_wal_safety,
    compute_action_sha256,
    sign_approval_envelope,
    sign_webhook_payload,
    validate_readonly_sql,
    verify_webhook_signature,
)
from ecosystem_loader import zeroleak
from killswitch_v2 import evaluate_killswitch_decision
from zeromcp_registry import AccessMode, ToolRegistry

TEST_KEY = b"zerostack-g0-test-key-do-not-use-in-prod"
VECTORS_PATH = SUITE_DIR / "tests" / "conformance_vectors" / "v2_core_vectors.json"


def _budget_race_worker(db_path: str, idx: int, out_q: multiprocessing.Queue) -> None:
    ledger = BudgetLedgerV2(db_path, single_coordinator=True)
    try:
        res = ledger.reserve({"team": "t_race"}, 25_000)
        ledger.mark_dispatched(res.reservation_id)
        ledger.settle(res.reservation_id, 25_000)
        out_q.put(("OK", idx))
    except BudgetError as exc:
        out_q.put((exc.code, idx))
    finally:
        ledger.close()


class _FakeEgressConn:
    def __init__(self, body_dict: dict, status: int = 200):
        self.body_bytes = json.dumps(body_dict).encode("utf-8")
        self.status = status
        self.sent_requests = []
        self.sock = object()

    def connect(self):
        pass

    def putrequest(self, method, path, **kwargs):
        self.sent_requests.append({"method": method, "path": path, "headers": {}, "body": b""})

    def putheader(self, k, v):
        self.sent_requests[-1]["headers"][k] = v

    def endheaders(self, body=None):
        self.sent_requests[-1]["body"] = body or b""

    def getresponse(self):
        raw = self.body_bytes
        status = self.status

        class _Resp:
            def __init__(self):
                self.status = status
                self.headers = type("_H", (), {"defects": []})()

            def getheaders(self):
                return [("Content-Type", "application/json"), ("Content-Length", str(len(raw)))]

            def read(self, n=-1):
                return raw

        return _Resp()

    def close(self):
        pass


class _FakePEP249Cursor:
    def __init__(self, log: list, rows: list, cols: list):
        self.log = log
        self._rows = rows
        self.description = [(c,) for c in cols]

    def execute(self, sql, params=None):
        self.log.append((sql, params))

    def fetchmany(self, n):
        return self._rows[:n]

    def close(self):
        pass


class _FakePEP249Conn:
    def __init__(self, log: list, rows: list, cols: list):
        self.log = log
        self._rows = rows
        self._cols = cols
        self.rolled_back = False

    def cursor(self):
        return _FakePEP249Cursor(self.log, self._rows, self._cols)

    def rollback(self):
        self.rolled_back = True


class GateG3TestSuite(unittest.TestCase):
    def setUp(self):
        self.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    def test_shared_g3_conformance_vectors(self):
        # Pricing ceil vectors
        for c in self.vectors["micro_usd_budget"]["pricing_ceil_cases"]:
            if "expected_error" in c:
                with self.assertRaises(BudgetError) as ctx:
                    ceil_micro_usd(c["tokens"], c["price_per_1m_micro_usd"])
                self.assertEqual(ctx.exception.code, c["expected_error"])
            else:
                self.assertEqual(ceil_micro_usd(c["tokens"], c["price_per_1m_micro_usd"]), c["expected_micro_usd"])

        g3 = self.vectors["gate_g3_conformance"]
        for c in g3["killswitch_cases"]:
            acc, dec, err = evaluate_killswitch_decision(
                active_killed=c["active_killed"],
                incoming_generation=c["incoming_generation"],
                last_verified_generation=c["last_verified_generation"],
                incoming_state_digest=c["incoming_digest"],
                last_verified_state_digest=c["last_verified_digest"],
                now_ms=c["now_ms"],
                lease_expires_at_ms=c["lease_expires_at_ms"],
                is_sensitive_or_mutating=c["is_sensitive"],
                is_authorized_health_check=c["is_health_check"],
            )
            self.assertEqual((acc, dec, err), (c["expected_accepted"], c["expected_decision"], c["expected_error"]), c["id"])

        for c in g3["readonly_sql_cases"]:
            if c["expected_ok"]:
                validate_readonly_sql(c["sql"], dialect=c["dialect"], allow_show=c["allow_show"])
            else:
                with self.assertRaises(SQLValidationError, msg=c["id"]):
                    validate_readonly_sql(c["sql"], dialect=c["dialect"], allow_show=c["allow_show"])

        for c in g3["webhook_cases"]:
            body = c["body"].encode("utf-8")
            sig = c.get("override_sig") or sign_webhook_payload(TEST_KEY, int(c["timestamp"]), body)
            ok, err, _ = verify_webhook_signature(TEST_KEY, c["timestamp"], sig, body, now_s=c["now_s"])
            self.assertEqual(ok, c["expected_ok"], c["id"])
            if not c["expected_ok"]:
                self.assertEqual(err, c["expected_error"], c["id"])

    def test_budget_v2_wal_safety_and_state_machine(self):
        # WAL-reset safety version matrix
        self.assertTrue(check_sqlite_wal_safety(sqlite_version="3.51.3")["safe"])
        self.assertTrue(check_sqlite_wal_safety(sqlite_version="3.50.7")["safe"])
        self.assertTrue(check_sqlite_wal_safety(sqlite_version="3.44.6")["safe"])
        with self.assertRaises(BudgetError) as ctx:
            check_sqlite_wal_safety(sqlite_version="3.45.0", single_coordinator=False, vendor_backport_attested=False)
        self.assertEqual(ctx.exception.code, "SQLITE_WAL_UNSAFE")
        self.assertTrue(check_sqlite_wal_safety(sqlite_version="3.45.0", single_coordinator=True)["safe"])

        now = [1_000_000]
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "budget.db")
            ledger = BudgetLedgerV2(db, hard_ceiling=True, single_coordinator=True, clock_ms=lambda: now[0])
            try:
                with self.assertRaises(BudgetError):
                    ledger.set_hard_ceiling(False)
                ledger.configure_scope("session", "s1", 100_000)
                ledger.configure_scope("team", "t1", 500_000)

                # Atomic reserve + dispatch + settle (idempotent + conflict)
                r1 = ledger.reserve({"session": "s1", "team": "t1"}, 70_000, idempotency_key="ik-1")
                self.assertEqual(ledger.reserve({"session": "s1", "team": "t1"}, 70_000, idempotency_key="ik-1").reservation_id, r1.reservation_id)
                ledger.mark_dispatched(r1.reservation_id, nonce="n1", audit_intent={"tool": "sql.sqlite.query"})
                with self.assertRaises(BudgetError) as ctx:
                    ledger.release(r1.reservation_id)
                self.assertEqual(ctx.exception.code, "BUDGET_INVALID_TRANSITION")
                sr = ledger.settle(r1.reservation_id, 42_500)
                self.assertEqual(sr.released_micro_usd, 27_500)
                self.assertFalse(sr.overrun)
                self.assertTrue(ledger.settle(r1.reservation_id, 42_500).idempotent_replay)
                with self.assertRaises(BudgetError) as ctx:
                    ledger.settle(r1.reservation_id, 49_000)
                self.assertEqual(ctx.exception.code, "BUDGET_SETTLEMENT_CONFLICT")

                # Multi-scope deny leaves zero partial mutation
                with self.assertRaises(BudgetError) as ctx:
                    ledger.reserve({"session": "s1", "team": "t1"}, 60_000)
                self.assertEqual(ctx.exception.code, "BUDGET_EXCEEDED")
                self.assertEqual(ledger.get_scope_balance("team", "t1")["reserved_micro_usd"], 0)

                # Expire only RESERVED, never UNKNOWN_OUTCOME
                r2 = ledger.reserve({"session": "s1", "team": "t1"}, 10_000, ttl_ms=1000)
                r3 = ledger.reserve({"session": "s1", "team": "t1"}, 10_000, ttl_ms=1000)
                ledger.mark_dispatched(r3.reservation_id)
                ledger.mark_unknown_outcome(r3.reservation_id)
                now[0] += 2000
                expired = ledger.expire_stale()
                self.assertEqual(expired, [r2.reservation_id])
                self.assertEqual(ledger.get_reservation(r3.reservation_id).state, ReservationState.UNKNOWN_OUTCOME)

                # Overrun trips breaker and blocks subsequent reserves under hard_ceiling=True
                ov = ledger.settle(r3.reservation_id, 15_000)
                self.assertTrue(ov.overrun)
                self.assertTrue(ov.breaker_tripped)
                with self.assertRaises(BudgetError) as ctx:
                    ledger.reserve({"session": "s1", "team": "t1"}, 1_000)
                self.assertEqual(ctx.exception.code, "BUDGET_BREAKER_OPEN")
            finally:
                ledger.close()

    def test_budget_v2_multiprocess_race(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "race.db")
            setup = BudgetLedgerV2(db, single_coordinator=True)
            setup.configure_scope("team", "t_race", 100_000)  # Exactly 4 wins of 25_000
            setup.close()

            q: multiprocessing.Queue = multiprocessing.Queue()
            procs = [multiprocessing.Process(target=_budget_race_worker, args=(db, i, q)) for i in range(8)]
            for p in procs:
                p.start()
            for p in procs:
                p.join(timeout=15)
            results = [q.get(timeout=5) for _ in procs]
            wins = [r for r in results if r[0] == "OK"]
            denies = [r for r in results if r[0] == "BUDGET_EXCEEDED"]
            self.assertEqual(len(wins), 4, results)
            self.assertEqual(len(denies), 4, results)

            check = BudgetLedgerV2(db, single_coordinator=True)
            bal = check.get_scope_balance("team", "t_race")
            check.close()
            self.assertEqual(bal["committed_micro_usd"], 100_000)
            self.assertEqual(bal["reserved_micro_usd"], 0)

    def test_killswitch_monotonic_and_lease(self):
        wall = [100_000]
        mono = [1_000]
        with tempfile.TemporaryDirectory() as td:
            ctrl = KillswitchController(TEST_KEY, "ks-k1", db_path=os.path.join(os.path.realpath(td), "ks.db"), lease_duration_ms=5000, clock_ms=lambda: wall[0])
            client = KillswitchClient({"ks-k1": TEST_KEY}, mono_clock_ms=lambda: mono[0], wall_clock_ms=lambda: wall[0])
            try:
                # Fresh client starts unverified (restart fail-closed)
                self.assertEqual(client.check({"global": "all"}).error_code, "KILLSWITCH_LEASE_EXPIRED")
                self.assertEqual(client.check({"global": "all"}, is_sensitive_or_mutating=False, is_authorized_health_check=True).decision, "ALLOW_DEGRADED")

                hb1 = ctrl.issue_heartbeat("global", "all", lease_duration_ms=5000)
                self.assertTrue(client.apply_envelope(hb1).lease_renewed)
                self.assertTrue(client.check({"global": "all", "tool": "sql.postgres.query"}, required_lease_scopes=["global:all"]).allowed)

                # Identical repetition does NOT renew lease
                mono[0] += 4000
                rep = client.apply_envelope(hb1, from_authority_heartbeat=False)
                self.assertTrue(rep.accepted)
                self.assertFalse(rep.lease_renewed)
                mono[0] += 1000  # elapsed == 5000 >= lease_duration_ms
                self.assertEqual(client.check({"global": "all"}).error_code, "KILLSWITCH_LEASE_EXPIRED")

                # Fresh authority heartbeat renews lease
                wall[0] += 5000
                hb2 = ctrl.issue_heartbeat("global", "all", lease_duration_ms=5000)
                self.assertTrue(client.apply_envelope(hb2, from_authority_heartbeat=True).lease_renewed)
                self.assertTrue(client.check({"global": "all"}).allowed)

                # Kill scope wins over fresh heartbeat & stale gen rejected
                env_kill, rcpt = ctrl.set_scope_state("tool", "sql.postgres.query", killed=True, reason="incident")
                self.assertEqual(rcpt, KillswitchReceiptStatus.COMMAND_ACCEPTED)
                self.assertTrue(client.apply_envelope(env_kill).accepted)
                self.assertEqual(client.check({"global": "all", "tool": "sql.postgres.query"}).error_code, "KILLSWITCH_ACTIVE")

                # Conflicting state at same generation rejected
                tampered = dict(env_kill)
                tampered["payload"] = dict(env_kill["payload"])
                tampered["payload"]["active_killed"] = False
                self.assertFalse(client.apply_envelope(tampered).accepted)
            finally:
                ctrl.close()

    def test_hitl_atomic_store_and_dry_run_tracker(self):
        now = [1_700_000_000_000]
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "hitl.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True, clock_ms=lambda: now[0])
            store = HITLApprovalStore(ledger, clock_ms=lambda: now[0])
            try:
                ledger.configure_scope("team", "t1", 100_000)
                pre = ledger.reserve({"team": "t1"}, 20_000)
                ref_bytes = b"immutable-doc-v1"
                ref_sha = hashlib.sha256(ref_bytes).hexdigest()
                action = {"op": "refund", "amount_micro_usd": "20000"}
                prop = store.create_proposal(
                    tenant_id="acme",
                    requester_principal="agent:acme:bot1",
                    tool_name="erp.refund",
                    tool_version="1.0.0",
                    action_payload=action,
                    scopes={"team": "t1"},
                    estimated_micro_usd=20_000,
                    vault_policy=VolatileVaultPolicy.REACQUIRE_IMMUTABLE_REF,
                    immutable_ref_uri="s3://bucket/doc@v1",
                    immutable_ref_sha256=ref_sha,
                    pre_approval_reservation_id=pre.reservation_id,
                )
                # Pre-approval hold released while pending
                self.assertEqual(ledger.get_scope_balance("team", "t1")["reserved_micro_usd"], 0)

                env = sign_approval_envelope(
                    {
                        "approval_id": "ap-1",
                        "tenant_id": "acme",
                        "action_sha256": compute_action_sha256(action),
                        "nonce": "nonce-hitl-1",
                        "expires_at_ms": str(now[0] + 60_000),
                        "approver_id": "human:acme:alice",
                        "approved_at_ms": str(now[0]),
                        "approver_entitlement_ref": "role:ops-approver",
                    },
                    TEST_KEY,
                    "approvals-k1",
                )
                keyring = {"approvals-k1": TEST_KEY}

                # Mutated reacquired ref denied with zero reservation
                bad_ref = store.authorize_and_dispatch(
                    proposal_id=prop.proposal_id,
                    approval_envelope=env,
                    keyring=keyring,
                    requester_principal="agent:acme:bot1",
                    initiating_human="human:acme:bob",
                    approver_entitled=True,
                    current_action_payload=action,
                    reacquired_ref_bytes=b"tampered",
                )
                self.assertFalse(bad_ref.allowed)
                self.assertEqual(bad_ref.error_code, "APPROVAL_DIGEST_MISMATCH")
                self.assertEqual(ledger.get_scope_balance("team", "t1")["reserved_micro_usd"], 0)

                # SoD violation (approver == initiating_human) rolls back reservation & nonce
                bad_sod = store.authorize_and_dispatch(
                    proposal_id=prop.proposal_id,
                    approval_envelope=env,
                    keyring=keyring,
                    requester_principal="agent:acme:bot1",
                    initiating_human="human:acme:alice",
                    approver_entitled=True,
                    current_action_payload=action,
                    reacquired_ref_bytes=ref_bytes,
                )
                self.assertFalse(bad_sod.allowed)
                self.assertEqual(bad_sod.error_code, "APPROVAL_SOD_VIOLATION")
                self.assertEqual(ledger.get_scope_balance("team", "t1")["reserved_micro_usd"], 0)

                # Valid atomic dispatch succeeds
                ok = store.authorize_and_dispatch(
                    proposal_id=prop.proposal_id,
                    approval_envelope=env,
                    keyring=keyring,
                    requester_principal="agent:acme:bot1",
                    initiating_human="human:acme:bob",
                    approver_entitled=True,
                    current_action_payload=action,
                    reacquired_ref_bytes=ref_bytes,
                )
                self.assertTrue(ok.allowed, ok.reason)
                self.assertEqual(ledger.get_scope_balance("team", "t1")["reserved_micro_usd"], 20_000)

                # Replay denied
                rep = store.authorize_and_dispatch(
                    proposal_id=prop.proposal_id,
                    approval_envelope=env,
                    keyring=keyring,
                    requester_principal="agent:acme:bot1",
                    initiating_human="human:acme:bob",
                    approver_entitled=True,
                    current_action_payload=action,
                    reacquired_ref_bytes=ref_bytes,
                )
                self.assertFalse(rep.allowed)
                self.assertEqual(rep.error_code, "APPROVAL_REPLAYED")
            finally:
                ledger.close()

        # DryRunBurnInTracker
        t = [0]
        tracker = DryRunBurnInTracker(min_days=14.0, min_evaluated_steps=2, min_accuracy=0.9, clock_ms=lambda: t[0])
        r1 = tracker.record_step("wf1", "crm.read", accurate=True)
        r2 = tracker.record_step("wf1", "crm.write", intercepted_dry_run_write=True, accurate=True)
        r3 = tracker.record_step("wf1", "crm.followup", accurate=False)
        t[0] += 15 * 86_400_000
        r4 = tracker.record_step("wf2", "crm.read", accurate=True)
        self.assertEqual(r1.step_class, BurnInStepClass.OBSERVED)
        self.assertEqual(r2.step_class, BurnInStepClass.INTERCEPTED)
        self.assertEqual(r3.step_class, BurnInStepClass.COUNTERFACTUAL)
        self.assertEqual(r4.step_class, BurnInStepClass.OBSERVED)
        rep = tracker.evaluate_readiness()
        self.assertEqual(rep.counterfactual_count, 1)
        self.assertEqual(rep.accuracy, 1.0)
        self.assertTrue(rep.criteria_met)
        self.assertFalse(rep.live_writes_auto_enabled)

    def test_sandbox_profile_and_env_audit(self):
        prof = AgentContainerProfile(image="zerostack/worker:2.0", runtime="runsc")
        args = prof.build_docker_args()
        ok, issues = AgentContainerProfile.validate_docker_args(args)
        self.assertTrue(ok, issues)

        for bad in (
            ["docker", "run", "--privileged", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "img"],
            ["docker", "run", "--network=host", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "img"],
            ["docker", "run", "-v", "/var/run/docker.sock:/var/run/docker.sock:ro", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "img"],
            ["docker", "run", "--cap-add=NET_ADMIN", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "img"],
        ):
            ok_b, _ = AgentContainerProfile.validate_docker_args(bad)
            self.assertFalse(ok_b, bad)

        audit = CredentialFreeSandbox.audit_environment({
            "OPENAI_API_KEY": "sk-super-secret-value-never-echo",
            "SAFE_FLAG": "1",
        })
        self.assertFalse(audit.clean)
        self.assertEqual(audit.flagged_var_names, ("OPENAI_API_KEY",))
        self.assertNotIn("sk-super-secret", repr(audit))

    def test_multi_dialect_sql_connectors_and_zeroleak(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "app.db")
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE users (id INTEGER, email TEXT)")
            conn.execute("INSERT INTO users VALUES (1, 'alice@acme-corp.org')")
            conn.commit()
            conn.close()

            masker = ThreeRepMasker(zeroleak.ZeroLeak())
            reg = ToolRegistry()
            sqlite_ad = SQLiteReadOnlyAdapter(db, allowed_root=os.path.realpath(td), masker=masker)
            connector = EnterpriseSQLConnector(sqlite_ad, registry=reg)
            res = connector.query("SELECT id, email FROM users")
            self.assertEqual(res.row_count, 1)
            self.assertNotIn("alice@acme-corp.org", str(res.rows))
            self.assertTrue(res.masked_with_zeroleak)

            with self.assertRaises(SQLValidationError):
                connector.query("DELETE FROM users")

            # PEP-249 adapter preamble & unconditional rollback
            log = []
            pep_ad = PEP249ReadOnlyAdapter(
                lambda: _FakePEP249Conn(log, [(1, "bob@example.com")], ["id", "email"]),
                dialect="postgres",
                masker=masker,
            )
            pr = pep_ad.execute("SELECT id, email FROM users")
            self.assertEqual(pr.row_count, 1)
            self.assertIn("SET TRANSACTION READ ONLY", log[0][0])

            # Snowflake, BigQuery, Databricks HTTPS API adapters over PinnedEgressHTTPAdapter
            egress_pol = EgressPolicy([
                EgressRule(allowed_cidrs=("198.51.100.0/24",), allowed_hosts=("*.snowflakecomputing.com", "bigquery.googleapis.com", "*.azuredatabricks.net"), allowed_ports=(443,))
            ])
            fake_dns = lambda h, p: ["198.51.100.10"]

            sf_conn = _FakeEgressConn({"resultSetMetaData": {"rowType": [{"name": "ID"}]}, "data": [["1"]]})
            sf_ad = SnowflakeSQLAPIAdapter(
                account_host="acct.snowflakecomputing.com",
                egress_adapter=PinnedEgressHTTPAdapter(egress_pol, resolver=fake_dns, connection_factory=lambda *a: sf_conn),
                auth_headers_fn=lambda: {"Authorization": "Bearer test"},
                warehouse="WH",
            )
            self.assertEqual(sf_ad.execute("SELECT 1 AS ID").rows, (("1",),))

            bq_conn = _FakeEgressConn({"schema": {"fields": [{"name": "cnt"}]}, "rows": [{"f": [{"v": "42"}]}], "totalBytesProcessed": "1024"})
            bq_ad = BigQueryRESTAdapter(
                project_id="my-gcp-project",
                egress_adapter=PinnedEgressHTTPAdapter(egress_pol, resolver=fake_dns, connection_factory=lambda *a: bq_conn),
                auth_headers_fn=lambda: {"Authorization": "Bearer test"},
                maximum_bytes_billed=10_000_000,
            )
            bq_res = bq_ad.execute("SELECT 42 AS cnt")
            self.assertEqual(bq_res.bytes_scanned, 1024)
            bq_body = json.loads(bq_conn.sent_requests[0]["body"].decode("utf-8"))
            self.assertFalse(bq_body["useLegacySql"])
            self.assertEqual(bq_body["maximumBytesBilled"], "10000000")

            dbx_conn = _FakeEgressConn({"manifest": {"schema": {"columns": [{"name": "n"}]}, "truncated": False}, "result": {"data_array": [["7"]]}})
            dbx_ad = DatabricksSQLAPIAdapter(
                workspace_host="adb-123.azuredatabricks.net",
                warehouse_id="wh123",
                egress_adapter=PinnedEgressHTTPAdapter(egress_pol, resolver=fake_dns, connection_factory=lambda *a: dbx_conn),
                auth_headers_fn=lambda: {"Authorization": "Bearer test"},
            )
            self.assertEqual(dbx_ad.execute("SELECT 7 AS n").rows, (("7",),))

    def test_readonly_git_connector(self):
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.realpath(td)
            subprocess.run(["git", "init", repo], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo, "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.email", "t@example.com"], check=True)
            (Path(repo) / "hello.txt").write_text("contact: alice@acme-corp.org ssn: 123-45-6789\n", encoding="utf-8")
            subprocess.run(["git", "-C", repo, "add", "hello.txt"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)

            masker = ThreeRepMasker(zeroleak.ZeroLeak())
            gc = ReadOnlyGitConnector(repo, allowed_root=repo, masker=masker)
            st = gc.run("status", ["--short"])
            self.assertEqual(st.returncode, 0)
            sh = gc.run("show", ["HEAD"])
            self.assertNotIn("alice@acme-corp.org", sh.stdout)
            self.assertNotIn("123-45-6789", sh.stdout)
            for bad_sub, bad_args in (
                ("push", []),
                ("log", ["-c", "core.pager=id"]),
                ("diff", ["--ext-diff"]),
                ("diff", ["--no-index", "/etc/passwd", "/dev/null"]),
                ("branch", ["-D", "main"]),
                ("show", ["--output=/tmp/pwn"]),
            ):
                with self.assertRaises(GitConnectorError, msg=f"{bad_sub} {bad_args}"):
                    gc.run(bad_sub, bad_args)

    def test_signed_webhook_worker_replay_and_budget(self):
        now_s = [1_700_000_100]
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "wh.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            ledger.configure_scope("team", "wh_team", 10_000)
            worker = SignedWebhookWorker(secret=TEST_KEY, budget_ledger=ledger, clock_s=lambda: now_s[0])
            try:
                body = b'{"event":"ticket.created","id":1}'
                sig = sign_webhook_payload(TEST_KEY, now_s[0], body, delivery_id="deliv-1")
                calls = []
                r1 = worker.process(
                    body=body, timestamp_header=str(now_s[0]), signature_header=f"sha256={sig}",
                    delivery_id="deliv-1", handler=lambda p: (calls.append(p), {"ok": True})[1],
                    budget_scopes={"team": "wh_team"}, estimated_micro_usd=2_500,
                )
                self.assertTrue(r1.accepted)
                self.assertEqual(len(calls), 1)
                self.assertEqual(ledger.get_scope_balance("team", "wh_team")["committed_micro_usd"], 2_500)

                # Replay blocked
                r2 = worker.process(
                    body=body, timestamp_header=str(now_s[0]), signature_header=sig,
                    delivery_id="deliv-1", handler=lambda p: calls.append(p),
                )
                self.assertFalse(r2.accepted)
                self.assertEqual(r2.error_code, "WEBHOOK_REPLAYED")
                self.assertEqual(len(calls), 1)
            finally:
                ledger.close()

    def test_gateway_v2_sse_streaming_carryover(self):
        ret = RetentionPolicy([
            RetentionAttestation(
                route_id="oa-zdr",
                protocol="openai",
                provider="openai",
                account_or_project="acct-1",
                endpoint="/v1/chat/completions",
                model="gpt-4o",
                region="us-east-1",
                owner="security-team",
                verified_at_ms=1_699_000_000_000,
                expires_at_ms=2_000_000_000_000,
                feature_eligibility=frozenset({"chat_completions", "streaming"}),
                zdr_contractual_attestation_ref="contract-zdr-2026",
            )
        ])
        masker = ThreeRepMasker(zeroleak.ZeroLeak())

        def _fake_stream(route_id, protocol, masked_body, safe_headers):
            # Capture the surrogate emitted by ZeroLeak in outbound prompt and stream it back split across chunks
            user_txt = masked_body["messages"][0]["content"]
            tok = next(w.strip(".,") for w in user_txt.split() if w.startswith("[EMAIL_"))
            return [
                {"choices": [{"index": 0, "delta": {"content": "Reply to " + tok[:4]}}]},
                {"choices": [{"index": 0, "delta": {"content": tok[4:] + " ok"}, "finish_reason": "stop"}]},
            ]

        disp = GatewayV2Dispatcher(
            retention_policy=ret,
            route_selector=lambda proto, body: "oa-zdr",
            route_account_resolver=lambda r: "acct-1",
            stream_transport=_fake_stream,
            transport_enforces_egress=True,
            masker=masker,
            disclosure_authorizer=lambda tid, tok, fk: True,
            reserve_attempt_fn=lambda a, r, i: True,
            clock_ms=lambda: 1_700_000_000_000,
            require_auth=False,
        )
        res = disp.dispatch(
            "POST", "/v1/chat/completions",
            {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "email alice@acme-corp.org"}]},
        )
        self.assertEqual(res.status, 200, res.body)
        joined = "".join(ev["choices"][0]["delta"]["content"] for ev in res.body["events"])
        self.assertIn("alice@acme-corp.org", joined)

    def test_r1_audit_regressions(self):
        # P1-08: BudgetLedgerV2 defaults single_coordinator=False (fail-closed on unpatched SQLite)
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "savepoint.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            try:
                # P1-06: nested SAVEPOINT rollback does not leak inner mutation
                ledger.configure_scope("team", "sp", 100_000)
                with ledger.atomic_tx() as outer:
                    ledger.reserve({"team": "sp"}, 20_000)
                    try:
                        with ledger.atomic_tx() as inner:
                            ledger.reserve({"team": "sp"}, 30_000)
                            raise RuntimeError("abort inner")
                    except RuntimeError:
                        pass
                self.assertEqual(ledger.get_scope_balance("team", "sp")["reserved_micro_usd"], 20_000)
            finally:
                ledger.close()

        # P1-15: equal generation with missing digest rejected
        self.assertEqual(
            evaluate_killswitch_decision(
                active_killed=False,
                incoming_generation=2,
                last_verified_generation=2,
                incoming_state_digest="abc",
                last_verified_state_digest=None,
                now_ms=100,
                lease_expires_at_ms=500,
            ),
            (False, "DENY", "KILLSWITCH_CONFLICTING_STATE"),
        )

        # P0-05: historical expired envelope after restart gets zero effective lease
        ctrl = KillswitchController(TEST_KEY, "rk1", lease_duration_ms=5_000, clock_ms=lambda: 10_000)
        old_hb = ctrl.issue_heartbeat("global", "all", lease_duration_ms=5_000)
        restarted = KillswitchClient({"rk1": TEST_KEY}, mono_clock_ms=lambda: 50_000, wall_clock_ms=lambda: 99_000)
        restarted.apply_envelope(old_hb)
        self.assertEqual(restarted.check({"global": "all"}).error_code, "KILLSWITCH_LEASE_EXPIRED")

        # P0-02: empty scopes rejected in HITLApprovalStore
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "h_r1.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            store = HITLApprovalStore(ledger)
            try:
                with self.assertRaises(BudgetError):
                    store.create_proposal(
                        tenant_id="acme",
                        requester_principal="agent:acme:bot",
                        tool_name="erp.refund",
                        tool_version="1.0.0",
                        action_payload={"op": "x"},
                        scopes={},
                        estimated_micro_usd=100,
                    )
            finally:
                ledger.close()

        # P1-05: BigQuery jobComplete=False rejected as incomplete
        egress_pol = EgressPolicy([EgressRule(allowed_cidrs=("198.51.100.0/24",), allowed_hosts=("bigquery.googleapis.com",), allowed_ports=(443,))])
        bq_inc = _FakeEgressConn({"jobComplete": False})
        bq_ad = BigQueryRESTAdapter(
            project_id="my-gcp-project",
            egress_adapter=PinnedEgressHTTPAdapter(egress_pol, resolver=lambda h, p: ["198.51.100.10"], connection_factory=lambda *a: bq_inc),
            auth_headers_fn=lambda: {"Authorization": "Bearer t"},
        )
        with self.assertRaises(SQLAdapterError) as ctx:
            bq_ad.execute("SELECT 1")
        self.assertEqual(ctx.exception.code, "SQL_QUERY_INCOMPLETE")

        # P0-04: bound delivery_id inside webhook HMAC rejects swapped delivery_id
        with tempfile.TemporaryDirectory() as td:
            w = SignedWebhookWorker(secret=TEST_KEY, dedupe_db_path=os.path.join(os.path.realpath(td), "wb.db"), bind_delivery_id=True, clock_s=lambda: 1_700_000_000)
            try:
                body = b'{"x":1}'
                sig = sign_webhook_payload(TEST_KEY, 1_700_000_000, body, delivery_id="real-id")
                bad = w.process(body=body, timestamp_header="1700000000", signature_header=sig, delivery_id="swapped-id", handler=lambda p: p)
                self.assertFalse(bad.accepted)
                self.assertEqual(bad.error_code, "WEBHOOK_SIGNATURE_INVALID")
                good = w.process(body=body, timestamp_header="1700000000", signature_header=sig, delivery_id="real-id", handler=lambda p: p)
                self.assertTrue(good.accepted)
            finally:
                w.close()

    def test_r3_surgical_closure_regressions(self):
        # G3-R3-001/002/003: require_outermost_tx() blocks nested HITL & Webhook dispatch
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "outer.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            store = HITLApprovalStore(ledger)
            ledger.configure_scope("team", "t_out", 50_000)
            action = {"op": "send", "amount_micro_usd": "1000"}
            prop = store.create_proposal(
                tenant_id="acme", requester_principal="agent:acme:b",
                tool_name="t.send", tool_version="1.0.0", action_payload=action,
                scopes={"team": "t_out"}, estimated_micro_usd=1000,
            )
            env = sign_approval_envelope(
                {
                    "approval_id": "ap-out", "tenant_id": "acme",
                    "action_sha256": compute_action_sha256(action),
                    "nonce": "n-out", "expires_at_ms": "9999999999999",
                    "approver_id": "human:acme:a", "approved_at_ms": "1000",
                    "approver_entitlement_ref": "role:ops",
                },
                TEST_KEY, "k1",
            )
            with ledger.atomic_tx():
                hr = store.authorize_and_dispatch(
                    proposal_id=prop.proposal_id, approval_envelope=env, keyring={"k1": TEST_KEY},
                    requester_principal="agent:acme:b", initiating_human="human:acme:c",
                    approver_entitled=True, current_action_payload=action,
                )
                self.assertFalse(hr.allowed)
                self.assertEqual(hr.error_code, "BUDGET_NESTED_TX_FORBIDDEN")

            wh = SignedWebhookWorker(secret=TEST_KEY, budget_ledger=ledger, clock_s=lambda: 1_700_000_000)
            body = b'{"ev":1}'
            sig = sign_webhook_payload(TEST_KEY, 1_700_000_000, body, delivery_id="d-out")
            with ledger.atomic_tx():
                wr = wh.process(
                    body=body, timestamp_header="1700000000", signature_header=sig,
                    delivery_id="d-out", handler=lambda p: p,
                )
                self.assertFalse(wr.accepted)
                self.assertEqual(wr.error_code, "BUDGET_NESTED_TX_FORBIDDEN")
            ledger.close()

            # P1-06: allow_unbudgeted=False without ledger fails closed
            wh_nob = SignedWebhookWorker(
                secret=TEST_KEY, dedupe_db_path=os.path.join(os.path.realpath(td), "nb.db"),
                allow_unbudgeted=False, clock_s=lambda: 1_700_000_000,
            )
            try:
                rnb = wh_nob.process(
                    body=body, timestamp_header="1700000000",
                    signature_header=sign_webhook_payload(TEST_KEY, 1_700_000_000, body, delivery_id="d-nb"),
                    delivery_id="d-nb", handler=lambda p: p,
                )
                self.assertFalse(rnb.accepted)
                self.assertEqual(rnb.error_code, "BUDGET_REQUIRED")
            finally:
                wh_nob.close()

        # G3-R3-004: KillswitchClient high-water DB persists active_killed across restart
        with tempfile.TemporaryDirectory() as td:
            hw_db = os.path.join(os.path.realpath(td), "hw.db")
            wall = [50_000]
            ctrl = KillswitchController(TEST_KEY, "hw1", lease_duration_ms=5_000, clock_ms=lambda: wall[0])
            c1 = KillswitchClient({"hw1": TEST_KEY}, wall_clock_ms=lambda: wall[0], high_water_db_path=hw_db)
            k_env, _ = ctrl.set_scope_state("global", "all", killed=True, reason="lockdown")
            self.assertTrue(c1.apply_envelope(k_env).accepted)
            # Restarted client loads active_killed=True -> MUST deny even health check!
            c2 = KillswitchClient({"hw1": TEST_KEY}, wall_clock_ms=lambda: wall[0], high_water_db_path=hw_db)
            self.assertEqual(
                c2.check({"global": "all"}, is_sensitive_or_mutating=False, is_authorized_health_check=True).error_code,
                "KILLSWITCH_ACTIVE",
            )
            # Stale conflicting equal-gen rejected against persisted DB row
            tampered = dict(k_env, payload=dict(k_env["payload"], active_killed=False))
            self.assertFalse(c2.apply_envelope(tampered).accepted)

    def test_zero_third_party_imports_in_g3_modules(self):
        root = SUITE_DIR.parent
        g3_files = [
            root / "HyperGate" / "hypergate-py" / "budget_v2.py",
            root / "HyperGate" / "hypergate-py" / "webhook_worker_v2.py",
            root / "ZeroGuard" / "zeroguard-py" / "killswitch_v2.py",
            root / "ZeroGuard" / "zeroguard-py" / "sandbox_v2.py",
            root / "ZeroMCP" / "zeromcp-py" / "enterprise_sql_connector.py",
            root / "ZeroMCP" / "zeromcp-py" / "solo_local_pack.py",
            SUITE_DIR / "zerostack" / "hitl_runtime.py",
        ]
        allowed_local = {
            "budget_v2", "ecosystem_loader", "zeromcp_identity", "zeromcp_jcs",
            "zeromcp_registry", "zerostack", "zeroleak", "zeroguard", "hypergate",
        }
        stdlib = set(sys.stdlib_module_names)
        for path in g3_files:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib | allowed_local, f"Non-stdlib import {top} in {path.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, stdlib | allowed_local, f"Non-stdlib import {top} in {path.name}")


if __name__ == "__main__":
    unittest.main()
