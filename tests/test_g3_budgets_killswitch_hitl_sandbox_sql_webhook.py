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
        ledger.mark_dispatched(res.reservation_id, audit_intent={"worker": idx})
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
                ledger.mark_dispatched(r3.reservation_id, audit_intent={"op": "test_unknown"})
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
            ctrl = KillswitchController(TEST_KEY, "ks-k1", db_path=os.path.join(os.path.realpath(td), "ks.db"), lease_duration_ms=5000, clock_ms=lambda: wall[0], single_coordinator=True)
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
        from zerostack.hitl_runtime import build_canonical_approval_action
        now = [1_700_000_000_000]
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "hitl.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True, clock_ms=lambda: now[0])
            store = HITLApprovalStore(ledger, clock_ms=lambda: now[0], default_deployment_profile="Solo/Local")
            try:
                ledger.configure_scope("team", "t1", 100_000)
                pre = ledger.reserve({"team": "t1"}, 20_000)
                ref_bytes = b"immutable-doc-v1"
                ref_sha = hashlib.sha256(ref_bytes).hexdigest()
                action = {"op": "refund", "amount_micro_usd": "20000"}
                canon_act = build_canonical_approval_action(
                    tenant_id="acme",
                    requester_principal="agent:acme:bot1",
                    initiating_human="human:acme:bob",
                    tool_name="erp.refund",
                    tool_version="1.0.0",
                    canonical_args=action,
                    immutable_ref_uri="s3://bucket/doc@v1",
                    immutable_ref_sha256=ref_sha,
                )
                prop = store.create_proposal(
                    tenant_id="acme",
                    requester_principal="agent:acme:bot1",
                    initiating_human="human:acme:bob",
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
                        "action_sha256": compute_action_sha256(canon_act),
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

                # SoD violation (caller attempting to contradict bound initiating_human) rolls back reservation & nonce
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
            store = HITLApprovalStore(ledger, default_deployment_profile="Solo/Local")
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
            w = SignedWebhookWorker(secret=TEST_KEY, dedupe_db_path=os.path.join(os.path.realpath(td), "wb.db"), bind_delivery_id=True, clock_s=lambda: 1_700_000_000, single_coordinator=True)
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
            store = HITLApprovalStore(ledger, default_deployment_profile="Solo/Local")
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
                allow_unbudgeted=False, clock_s=lambda: 1_700_000_000, single_coordinator=True,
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
            c1 = KillswitchClient({"hw1": TEST_KEY}, wall_clock_ms=lambda: wall[0], high_water_db_path=hw_db, single_coordinator=True)
            c2 = None
            try:
                k_env, _ = ctrl.set_scope_state("global", "all", killed=True, reason="lockdown")
                self.assertTrue(c1.apply_envelope(k_env).accepted)
                # Restarted client loads active_killed=True -> MUST deny even health check!
                c2 = KillswitchClient({"hw1": TEST_KEY}, wall_clock_ms=lambda: wall[0], high_water_db_path=hw_db, single_coordinator=True)
                self.assertEqual(
                    c2.check({"global": "all"}, is_sensitive_or_mutating=False, is_authorized_health_check=True).error_code,
                    "KILLSWITCH_ACTIVE",
                )
                # Stale conflicting equal-gen rejected against persisted DB row
                tampered = dict(k_env, payload=dict(k_env["payload"], active_killed=False))
                self.assertFalse(c2.apply_envelope(tampered).accepted)
            finally:
                c1.close()
                if c2 is not None:
                    c2.close()
                if hasattr(ctrl, "close"):
                    ctrl.close()

    def test_zero_third_party_imports_in_g3_modules(self):
        def _pfile(repo: str, *parts: str) -> Path:
            sub = SUITE_DIR / "packages" / repo / Path(*parts)
            return sub if sub.exists() else (SUITE_DIR.parent / repo / Path(*parts))

        g3_files = [
            _pfile("HyperGate", "hypergate-py", "budget_v2.py"),
            _pfile("HyperGate", "hypergate-py", "webhook_worker_v2.py"),
            _pfile("ZeroGuard", "zeroguard-py", "killswitch_v2.py"),
            _pfile("ZeroGuard", "zeroguard-py", "sandbox_v2.py"),
            _pfile("ZeroMCP", "zeromcp-py", "enterprise_sql_connector.py"),
            _pfile("ZeroMCP", "zeromcp-py", "solo_local_pack.py"),
            SUITE_DIR / "zerostack" / "hitl_runtime.py",
        ]
        allowed_local = {
            "budget_v2", "ecosystem_loader", "zeromcp", "zeromcp_identity", "zeromcp_jcs",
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

    def test_g3_1_reconciled_security_and_parity_regressions(self):
        # 1. Shared Gate G3.1 SQL lexical/Unicode/restricted vectors
        g31 = self.vectors["gate_g3_1_conformance"]
        for c in g31["sql_vectors"]:
            if c["expected_ok"]:
                validate_readonly_sql(c["sql"], dialect=c["dialect"], allow_show=c["allow_show"])
            else:
                with self.assertRaises(SQLValidationError, msg=c["id"]):
                    validate_readonly_sql(c["sql"], dialect=c["dialect"], allow_show=c["allow_show"])

        # 2. P0-2 Structural Docker run validator + builder self-validation + expanded env audit
        for bad_args in (
            ["docker", "run", "alpine", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--volume=/:/host", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "-v", "/var/run:/x:ro", "alpine"],
            ["docker", "run", "--read-only", "--read-only=false", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges:false", "--user=65532:65532", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--mount=type=bind,source=/,target=/tmp/host", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=0:0", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--device=/dev/kmsg", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--env-file=.env", "alpine"],
        ):
            ok, _ = AgentContainerProfile.validate_docker_args(bad_args)
            self.assertFalse(ok, f"Docker validator allowed unsafe args: {bad_args}")
        good_args = AgentContainerProfile(image="alpine:3.20").build_docker_args()
        self.assertTrue(AgentContainerProfile.validate_docker_args(good_args)[0])
        rep_env = CredentialFreeSandbox.audit_environment({"HF_TOKEN": "hf_secret", "VAULT_TOKEN": "hvs.x", "MYSQL_PWD": "pw"})
        self.assertFalse(rep_env.clean)
        self.assertEqual(set(rep_env.flagged_var_names), {"HF_TOKEN", "VAULT_TOKEN", "MYSQL_PWD"})

        # 3. P0-3, P0-4, P1-8, P1-10 Hardened ReadOnlyGitConnector
        import subprocess as _sp
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(os.path.realpath(td), "repo")
            os.makedirs(repo)
            _sp.run(["git", "init", repo], check=True, capture_output=True)
            _sp.run(["git", "-C", repo, "config", "user.email", "t@example.org"], check=True)
            _sp.run(["git", "-C", repo, "config", "user.name", "Test"], check=True)
            with open(os.path.join(repo, "a.txt"), "w", encoding="utf-8") as f:
                f.write("hello\n")
            _sp.run(["git", "-C", repo, "add", "a.txt"], check=True)
            _sp.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)

            gc = ReadOnlyGitConnector(repo, allowed_root=os.path.realpath(td))
            with self.assertRaises(Exception) as ctx:
                gc.run("diff", ["/dev/null", "/etc/passwd"])
            self.assertIn("GIT_PATH_DENIED", str(ctx.exception))
            # branch with positional args is forced to --list (does NOT create a branch!)
            br = gc.run("branch", ["evil_branch", "HEAD"])
            self.assertNotIn("evil_branch", _sp.check_output(["git", "-C", repo, "branch", "--list"], text=True))
            # .git/config executable key refused
            _sp.run(["git", "-C", repo, "config", "core.fsmonitor", "/bin/true"], check=True)
            with self.assertRaises(Exception) as ctx:
                ReadOnlyGitConnector(repo, allowed_root=os.path.realpath(td))
            self.assertIn("GIT_UNTRUSTED_CONFIG", str(ctx.exception))

        # 4. P1-D SQL column masking & byte cap on 0 rows + P1-6 autocommit rejection
        class _ACConn:
            @property
            def autocommit(self):
                return True
            def cursor(self):
                raise AssertionError("Should not open cursor when autocommit cannot be disabled")
            def rollback(self):
                pass
            def close(self):
                pass
        with self.assertRaises(SQLAdapterError) as ctx:
            PEP249ReadOnlyAdapter(lambda: _ACConn(), dialect="postgres").execute("SELECT 1")
        self.assertEqual(ctx.exception.code, "SQL_READONLY_VIOLATION")

        z_eng = ThreeRepMasker(zeroleak.ZeroLeak())
        fake_log = []
        ad_col = PEP249ReadOnlyAdapter(
            lambda: _FakePEP249Conn(fake_log, [], ["alice@acme-corp.org"]),
            dialect="sqlite",
            masker=z_eng,
            max_bytes=5,
        )
        col_res = ad_col.execute("SELECT 1")
        self.assertTrue(col_res.truncated)
        self.assertNotIn("alice@acme-corp.org", "".join(col_res.columns))

        # 5. P1-1, P1-3, P1-4, P1-A/B/C HITL BYOK vault, zero plaintext, initiator binding, §7.3 precedence, reauth
        from zerostack.byok import BYOKGuard
        class _XorTestProvider:
            def active_key_id(self):
                return "k-test"
            def encrypt(self, pt, aad, kid):
                n = b"0123456789ab"
                ct = bytes(b ^ 0x5A for b in pt)
                return ct, n
            def decrypt(self, ct, nonce, aad, kid):
                return bytes(b ^ 0x5A for b in ct)
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "hitl31.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            ledger.configure_scope("team", "t_h", 100_000)
            revoked = [False]
            ks_ctrl_h = KillswitchController(TEST_KEY, "ksh1", lease_duration_ms=60_000)
            ks_cli_h = KillswitchClient({"ksh1": TEST_KEY})
            for st_k, sid_k in (("global", "all"), ("tenant", "acme"), ("tool", "erp.refund"), ("agent", "agent:acme:bot")):
                ks_cli_h.apply_envelope(ks_ctrl_h.issue_heartbeat(st_k, sid_k, lease_duration_ms=60_000))
            store = HITLApprovalStore(
                ledger,
                byok_guard=BYOKGuard(provider=_XorTestProvider()),
                enforcer_check_fn=lambda ctx: (False, "TOOL_REVOKED_DENIED", "revoked") if revoked[0] else (True, None, ""),
                killswitch_client=ks_cli_h,
                approver_entitlement_fn=lambda app_id, ref, act: app_id in ("human:acme:bob", "human:acme:alice"),
            )
            from zerostack.hitl_runtime import build_canonical_approval_action
            action = {"tenant_id": "acme", "requester_principal": "agent:acme:bot", "initiating_human": "human:acme:alice", "secret_arg": "TOP_SECRET_VAL"}
            canon_action = build_canonical_approval_action(
                tenant_id="acme", requester_principal="agent:acme:bot",
                initiating_human="human:acme:alice", tool_name="erp.refund",
                tool_version="1.0.0", canonical_args={"secret_arg": "TOP_SECRET_VAL"},
            )
            prop = store.create_proposal(
                tenant_id="acme", requester_principal="agent:acme:bot",
                initiating_human="human:acme:alice",
                tool_name="erp.refund", tool_version="1.0.0",
                action_payload=action, scopes={"team": "t_h"}, estimated_micro_usd=500,
                vault_policy=VolatileVaultPolicy.BYOK_ENCRYPTED,
            )
            # Zero plaintext in DB!
            raw_json = ledger._sqlite_conn.execute("SELECT action_json FROM hitl_proposals WHERE proposal_id = ?", (prop.proposal_id,)).fetchone()[0]
            self.assertNotIn("TOP_SECRET_VAL", raw_json)

            # Spoofing initiating_human denied
            alice_env = sign_approval_envelope(
                {
                    "approval_id": "ap-spoof", "tenant_id": "acme",
                    "action_sha256": compute_action_sha256(canon_action),
                    "nonce": "n-spoof", "expires_at_ms": "9999999999999",
                    "approver_id": "human:acme:alice", "approved_at_ms": "1000",
                    "approver_entitlement_ref": "role:ops",
                },
                TEST_KEY, "k1",
            )
            res_spoof = store.authorize_and_dispatch(
                proposal_id=prop.proposal_id, approval_envelope=alice_env, keyring={"k1": TEST_KEY},
                requester_principal="agent:acme:bot", initiating_human="human:acme:bob",
                approver_entitled=True, current_action_payload=action,
            )
            self.assertFalse(res_spoof.allowed)
            self.assertEqual(res_spoof.error_code, "APPROVAL_SOD_VIOLATION")

            # Pending tool revocation denies execution WITHOUT consuming nonce
            bob_env = sign_approval_envelope(
                {
                    "approval_id": "ap-ok", "tenant_id": "acme",
                    "action_sha256": compute_action_sha256(canon_action),
                    "nonce": "n-live", "expires_at_ms": "9999999999999",
                    "approver_id": "human:acme:bob", "approved_at_ms": "1000",
                    "approver_entitlement_ref": "role:ops",
                },
                TEST_KEY, "k1",
            )
            revoked[0] = True
            res_rev = store.authorize_and_dispatch(
                proposal_id=prop.proposal_id, approval_envelope=bob_env, keyring={"k1": TEST_KEY},
                requester_principal="agent:acme:bot", approver_entitled=True, current_action_payload=action,
            )
            self.assertFalse(res_rev.allowed)
            self.assertEqual(res_rev.error_code, "TOOL_REVOKED_DENIED")
            revoked[0] = False
            res_ok = store.authorize_and_dispatch(
                proposal_id=prop.proposal_id, approval_envelope=bob_env, keyring={"k1": TEST_KEY},
                requester_principal="agent:acme:bot", approver_entitled=True, current_action_payload=action,
            )
            self.assertTrue(res_ok.allowed, res_ok.reason)
            self.assertIsNotNone(res_ok.recovered_action)
            self.assertEqual(res_ok.recovered_action["canonical_args"]["secret_arg"], "TOP_SECRET_VAL")
            # Replaying consumed nonce hits APPROVAL_REPLAYED even when SoD/entitlement fail!
            res_rep = store.authorize_and_dispatch(
                proposal_id=prop.proposal_id, approval_envelope=bob_env, keyring={"k1": TEST_KEY},
                requester_principal="agent:acme:bot", approver_entitled=False, current_action_payload=action,
            )
            self.assertEqual(res_rep.error_code, "APPROVAL_REPLAYED")
            ledger.close()

        # 6. P1-15 & Elevated P2: KillswitchController Enterprise durable check + equal-gen renewal DB persist
        with self.assertRaises(ValueError):
            KillswitchController(TEST_KEY, "k1", deployment_profile="Enterprise Multi-Host VPC")
        with tempfile.TemporaryDirectory() as td:
            wall = [100_000]
            mono = [1_000]
            hw = os.path.join(os.path.realpath(td), "hw_ren.db")
            ctrl = KillswitchController(TEST_KEY, "k1", lease_duration_ms=5_000, clock_ms=lambda: wall[0])
            c = KillswitchClient({"k1": TEST_KEY}, mono_clock_ms=lambda: mono[0], wall_clock_ms=lambda: wall[0], high_water_db_path=hw, single_coordinator=True)
            try:
                hb1 = ctrl.issue_heartbeat("global", "all", lease_duration_ms=5_000)
                c.apply_envelope(hb1)
                wall[0] += 2_000
                mono[0] += 2_000
                hb2 = ctrl.issue_heartbeat("global", "all", lease_duration_ms=5_000)
                self.assertTrue(c.apply_envelope(hb2, from_authority_heartbeat=True).lease_renewed)
                # Verify persisted issued_at_ms actually advanced in ks_high_water!
                row_iss = c._hw_conn.execute("SELECT issued_at_ms FROM ks_high_water WHERE scope_key='global:all'").fetchone()[0]
                self.assertEqual(int(row_iss), 102_000)
            finally:
                c.close()
                if hasattr(ctrl, "close"):
                    ctrl.close()

        # 7. P1-17, P1-18, P1-19, P1-20: Gateway raw stream caps, egress target check, lifecycle hooks, real HTTP SSE framing
        from gateway_v2 import GatewayV2Dispatcher, PrivateGatewayV2Server
        import urllib.request as _urlreq
        now_ms = 1_700_000_000_000
        rp = RetentionPolicy([
            RetentionAttestation(
                route_id="r-sse", provider="openai", protocol="openai", endpoint="/v1/chat/completions",
                model="gpt-test", region="us", account_or_project="acct-1", owner="ops",
                verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 60_000,
                zdr_contractual_attestation_ref="ref://zdr", feature_eligibility=frozenset({"chat_completions", "streaming"}),
            )
        ])
        ep_deny = EgressPolicy([EgressRule(allowed_cidrs=("198.51.100.0/24",), allowed_hosts=("allowed.internal",), allowed_ports=(443,))])
        hook_log = []
        disp_deny = GatewayV2Dispatcher(
            retention_policy=rp,
            egress_policy=ep_deny,
            route_selector=lambda proto, body: "r-sse",
            route_account_resolver=lambda r: "acct-1",
            route_url_resolver=lambda r: "https://evil.example.org/v1/chat/completions",
            stream_transport=lambda *a: iter([]),
            transport_enforces_egress=True,
            require_auth=False,
            allow_unmasked=True,
            allow_unbudgeted=True,
            clock_ms=lambda: now_ms,
        )
        r_ed = disp_deny.dispatch("POST", "/v1/chat/completions", {"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": "hi"}]}, {})
        self.assertEqual(r_ed.status, 403)
        self.assertEqual(r_ed.body["error"]["code"], "EGRESS_DESTINATION_DENIED")

        disp_sse = GatewayV2Dispatcher(
            retention_policy=rp,
            egress_policy=ep_deny,
            route_selector=lambda proto, body: "r-sse",
            route_account_resolver=lambda r: "acct-1",
            route_url_resolver=lambda r: "https://allowed.internal/v1/chat/completions",
            stream_transport=lambda *a: iter([{"id": "c1", "choices": [{"index": 0, "delta": {"content": "hello"}}]}]),
            stream_accounting_hooks={
                "reserve": lambda i, r, idn: (hook_log.append("reserve") or "tok-1"),
                "dispatch": lambda t, r, idn: hook_log.append("dispatch"),
                "release": lambda t: hook_log.append("release"),
                "settle": lambda t, evs: hook_log.append(("settle", len(evs))),
                "mark_unknown_outcome": lambda t, reason: hook_log.append(("unknown", reason)),
            },
            transport_enforces_egress=True,
            require_auth=False,
            allow_unmasked=True,
            clock_ms=lambda: now_ms,
        )
        import http.client as _hc
        srv = PrivateGatewayV2Server(disp_sse, host="127.0.0.1", port=0)
        srv.start()
        try:
            port = srv._server.server_address[1]
            conn = _hc.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                body_b = json.dumps({"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8")
                conn.request("POST", "/v1/chat/completions", body=body_b, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                ct = resp.getheader("Content-Type", "")
                raw_sse = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200, raw_sse)
                self.assertIn("text/event-stream", ct)
                self.assertNotIn("application/json", ct)
                self.assertIn("data: {", raw_sse)
                self.assertIn("data: [DONE]", raw_sse)
            finally:
                conn.close()
            self.assertEqual(hook_log, ["reserve", "dispatch", ("settle", 1)])
        finally:
            srv.stop()

    def test_g3_1_r3_closure_regressions(self):
        from zerostack.hitl_runtime import build_canonical_approval_action
        from budget_v2 import PostgresBudgetBackend
        from gateway_v2 import GatewayV2Dispatcher
        from zerostack.byok import evaluate_approval

        # 1. PG shared cursor rowcount capture BEFORE RELEASE SAVEPOINT resets rowcount to -1
        class _SharedPgCursor:
            def __init__(self, state):
                self._state = state
                self.rowcount = -1
                self._last = None
            def execute(self, sql, params=None):
                s = " ".join(sql.split()).upper()
                if s.startswith("CREATE TABLE"):
                    self.rowcount = -1
                elif "ON CONFLICT (IDEMPOTENCY_KEY) DO NOTHING" in s:
                    if params[1] in self._state["idem"]:
                        self.rowcount = 0
                    else:
                        self._state["idem"][params[1]] = (params[0], params[2], params[3], params[4], params[5], params[6], params[7])
                        self.rowcount = 1
                elif s.startswith("RELEASE SAVEPOINT") or s.startswith("SAVEPOINT") or s.startswith("ROLLBACK TO SAVEPOINT"):
                    # Mimic psycopg2 resetting shared cursor.rowcount to -1
                    self.rowcount = -1
                elif "SELECT LIMIT_MICRO_USD" in s:
                    self._last = self._state["scopes"].get((params[0], params[1]))
                    self.rowcount = 1 if self._last else 0
                elif "UPDATE" in s and "_SCOPES" in s:
                    k = (params[2], params[3])
                    lim, comm, _resv, brk = self._state["scopes"][k]
                    self._state["scopes"][k] = (lim, comm, params[0], brk)
                    self.rowcount = 1
                elif "WHERE IDEMPOTENCY_KEY =" in s:
                    if params[0] in self._state["idem"]:
                        # Simulate winner appearing right on conflict lookup
                        w = self._state["idem"][params[0]]
                        self._last = (w[0], params[0], w[1], w[2], None, 0, False, False, w[3], w[4], w[5], w[6], None, None, None)
                    else:
                        self._last = None
                else:
                    self.rowcount = 0
            def fetchone(self):
                return self._last
            def fetchall(self):
                return []
            def close(self):
                pass
        class _SharedPgConn:
            def __init__(self, state):
                self._state = state
                self.autocommit = False
                self._cur = _SharedPgCursor(state)
            def cursor(self):
                return self._cur
            def commit(self):
                pass
            def rollback(self):
                pass
            def close(self):
                pass
        st = {
            "scopes": {("team", "pg1"): (100_000, 0, 0, False)},
            "idem": {"ik-win": ("res-winner", "RESERVED", 40_000, '[["team","pg1"]]', 1000, 9999999, 1000)},
        }
        pg_b = PostgresBudgetBackend(lambda: _SharedPgConn(st), table_prefix="t_pg_")
        pg_l = BudgetLedgerV2(pg_backend=pg_b, clock_ms=lambda: 1000)
        # Force the INSERT conflict path by returning None on the initial pre-check only
        orig_fetchone = pg_b._get_conn()._cur.fetchone
        seen_sel = [0]
        def _race_fetchone():
            seen_sel[0] += 1
            if seen_sel[0] == 1:
                return None  # simulate concurrent winner arriving between pre-check and INSERT
            return orig_fetchone()
        pg_b._get_conn()._cur.fetchone = _race_fetchone
        winner = pg_l.reserve({"team": "pg1"}, 40_000, idempotency_key="ik-win")
        self.assertEqual(winner.reservation_id, "res-winner")
        # Scope reserved balance MUST be rolled back to 0 (no phantom +40_000 leak!)
        self.assertEqual(st["scopes"][("team", "pg1")][2], 0)
        pg_l.close()

        # 2. HITL Enterprise requires enforcer_check_fn + killswitch_client; cross-tool swap blocked by §7.1 9-field canonical action
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "h3.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            ledger.configure_scope("team", "t3", 50_000)
            with self.assertRaises(ValueError):
                HITLApprovalStore(ledger)  # missing enforcer_check_fn & killswitch_client
            ks_c = KillswitchController(TEST_KEY, "k3", lease_duration_ms=60_000)
            ks_cli = KillswitchClient({"k3": TEST_KEY})
            for stk, sdk in (("global", "all"), ("tenant", "acme"), ("tool", "report.read"), ("tool", "account.delete"), ("agent", "agent:acme:bot")):
                ks_cli.apply_envelope(ks_c.issue_heartbeat(stk, sdk, lease_duration_ms=60_000))
            store = HITLApprovalStore(
                ledger,
                enforcer_check_fn=lambda ctx: (True, None, ""),
                killswitch_client=ks_cli,
                approver_entitlement_fn=lambda app_id, ref, act: True,
            )
            p_a = store.create_proposal(
                tenant_id="acme", requester_principal="agent:acme:bot", initiating_human="human:acme:u1",
                tool_name="report.read", tool_version="1.0.0", action_payload={"id": 5},
                scopes={"team": "t3"}, estimated_micro_usd=100,
            )
            p_b = store.create_proposal(
                tenant_id="acme", requester_principal="agent:acme:bot", initiating_human="human:acme:u1",
                tool_name="account.delete", tool_version="1.0.0", action_payload={"id": 5},
                scopes={"team": "t3"}, estimated_micro_usd=100,
            )
            self.assertNotEqual(p_a.action_sha256, p_b.action_sha256)
            env_a = sign_approval_envelope({
                "approval_id": "ap-a", "tenant_id": "acme", "action_sha256": p_a.action_sha256,
                "nonce": "n-a", "expires_at_ms": "9999999999999",
                "approver_id": "human:acme:boss", "approved_at_ms": "1000", "approver_entitlement_ref": "role:admin",
            }, TEST_KEY, "k1")
            swap = store.authorize_and_dispatch(
                proposal_id=p_b.proposal_id, approval_envelope=env_a, keyring={"k1": TEST_KEY},
                requester_principal="agent:acme:bot", approver_entitled=True, current_action_payload={"id": 5},
            )
            self.assertFalse(swap.allowed)
            self.assertEqual(swap.error_code, "APPROVAL_DIGEST_MISMATCH")
            # Caller cannot omit tool scope via killswitch_scopes override
            ks_c.set_scope_state("tool", "report.read", killed=True, reason="incident")
            ks_cli.apply_envelope(ks_c.set_scope_state("tool", "report.read", killed=True, reason="incident")[0])
            ks_bypass = store.authorize_and_dispatch(
                proposal_id=p_a.proposal_id, approval_envelope=env_a, keyring={"k1": TEST_KEY},
                requester_principal="agent:acme:bot", approver_entitled=True, current_action_payload={"id": 5},
                killswitch_scopes={"global": "all"},
            )
            self.assertFalse(ks_bypass.allowed)
            self.assertEqual(ks_bypass.error_code, "KILLSWITCH_ACTIVE")
            # allow_stored_action_only forbidden outside Solo/Local
            no_live = store.authorize_and_dispatch(
                proposal_id=p_a.proposal_id, approval_envelope=env_a, keyring={"k1": TEST_KEY},
                requester_principal="agent:acme:bot", approver_entitled=True,
                current_action_payload=None, allow_stored_action_only=True,
            )
            self.assertFalse(no_live.allowed)
            self.assertEqual(no_live.error_code, "APPROVAL_DIGEST_MISMATCH")
            # byok.evaluate_approval checks nonce_already_used BEFORE allow_local_self_approval type check
            ev_rep = evaluate_approval(
                envelope=env_a, keyring={"k1": TEST_KEY}, computed_action_sha256=p_a.action_sha256,
                now_ms="2000", requester_principal="agent:acme:bot", initiating_human="human:acme:u1",
                nonce_already_used=True, allow_local_self_approval="not-a-bool",  # type: ignore[arg-type]
            )
            self.assertEqual(ev_rep.error_code, "APPROVAL_REPLAYED")
            ledger.close()

        # 3. Docker mount alias shadowing, // root, child denylist, env secrets, security-opt, log-driver, resource limits
        for bad_d in (
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "--mount=type=bind,source=/safe,src=/var/run/docker.sock,target=/x,readonly", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "--mount=type=bind,source=/safe,target=/x,readonly,ro=false", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-v", "//:/host:ro", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-v", "/etc/shadow:/s:ro", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-v", "/root/.ssh:/k:ro", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-v", "/var/lib/docker:/d:ro", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-e", "AWS_SECRET_ACCESS_KEY", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--security-opt=label=disable", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--log-driver=syslog", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,exec,nosuid", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "alpine"],
        ):
            ok_d, _ = AgentContainerProfile.validate_docker_args(bad_d)
            self.assertFalse(ok_d, f"Docker validator allowed R3 bypass: {bad_d}")

        # 4. ReadOnlyGitConnector: filter "a=b" clean & re-audit in run()
        import subprocess as _sp
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(os.path.realpath(td), "grepo")
            os.makedirs(repo)
            _sp.run(["git", "init", repo], check=True, capture_output=True)
            _sp.run(["git", "-C", repo, "config", "user.email", "t@example.org"], check=True)
            _sp.run(["git", "-C", repo, "config", "user.name", "Test"], check=True)
            Path(os.path.join(repo, "f.txt")).write_text("hi\n", encoding="utf-8")
            _sp.run(["git", "-C", repo, "add", "f.txt"], check=True)
            _sp.run(["git", "-C", repo, "commit", "-m", "init"], check=True, capture_output=True)
            gc = ReadOnlyGitConnector(repo, allowed_root=repo)
            with open(os.path.join(repo, ".git", "config"), "a", encoding="utf-8") as cf:
                cf.write('[filter "a=b"]\n\tclean = /bin/true\n')
            with self.assertRaises(GitConnectorError):
                gc.run("status", ["--short"])

        # 5. Killswitch :memory: rejected in Enterprise, close() blocks mutations, kill stays active in memory on DB error
        with self.assertRaises(ValueError):
            KillswitchController(TEST_KEY, "k-mem", db_path=":memory:", deployment_profile="Enterprise Multi-Host VPC")
        ks_c2 = KillswitchController(TEST_KEY, "k-cl")
        ks_c2.close()
        with self.assertRaises(RuntimeError):
            ks_c2.issue_heartbeat("global", "all")
        with tempfile.TemporaryDirectory() as td:
            hw_f = os.path.join(os.path.realpath(td), "hw_fail.db")
            cli_f = KillswitchClient({"k-fl": TEST_KEY}, high_water_db_path=hw_f, single_coordinator=True)
            ctrl_f = KillswitchController(TEST_KEY, "k-fl")
            cli_f.apply_envelope(ctrl_f.issue_heartbeat("global", "all", lease_duration_ms=60_000))
            cli_f._hw_conn.close()  # force DB write failure on next kill
            k_env_f, _ = ctrl_f.set_scope_state("global", "all", killed=True, reason="outage")
            res_kf = cli_f.apply_envelope(k_env_f)
            self.assertEqual(res_kf.error_code, "KILLSWITCH_PERSIST_ERROR")
            self.assertEqual(cli_f.check({"global": "all"}).error_code, "KILLSWITCH_ACTIVE")

        # 5b. R3 post-closure: sandbox ancestor/dotdir/new-env, webhook skew error code, HITL contradictory metadata
        for bad_r3p in (
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-v", "/var:/v:ro", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-v", "/home/u/.ssh:/k:ro", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-e", "GITLAB_TOKEN", "alpine"],
            ["docker", "run", "--read-only", "--cap-drop=ALL", "--network=none", "--security-opt=no-new-privileges", "--user=65532:65532", "--memory=256m", "--pids-limit=64", "--tmpfs=/tmp:rw,noexec,nosuid", "-e", "AWS_ACCESS_KEY_ID", "alpine"],
        ):
            self.assertFalse(AgentContainerProfile.validate_docker_args(bad_r3p)[0], bad_r3p)
        ok_sk, err_sk, _ = verify_webhook_signature(TEST_KEY, "1700000000", "0" * 64, b"{}", now_s=1700000000, max_skew_s=999)
        self.assertFalse(ok_sk)
        self.assertEqual(err_sk, "WEBHOOK_CONFIG_INVALID")

        # 6. Webhook Enterprise defaults allow_unbudgeted=False & requires bind_delivery_id=True
        with self.assertRaises(ValueError):
            SignedWebhookWorker(secret=TEST_KEY, dedupe_db_path=":memory:", bind_delivery_id=False, deployment_profile="Enterprise Multi-Host VPC", single_coordinator=True)

        # 7. Gateway streaming: egress without resolver fails closed; incomplete hooks fail closed; settle failure returns 502
        now_ms = 1_700_000_000_000
        rp = RetentionPolicy([
            RetentionAttestation(
                route_id="r-s3", provider="openai", protocol="openai", endpoint="/v1/chat/completions",
                model="gpt-test", region="us", account_or_project="acct-1", owner="ops",
                verified_at_ms=now_ms - 1000, expires_at_ms=now_ms + 60_000,
                zdr_contractual_attestation_ref="ref://zdr", feature_eligibility=frozenset({"chat_completions", "streaming"}),
            )
        ])
        ep = EgressPolicy([EgressRule(allowed_cidrs=("198.51.100.0/24",), allowed_hosts=("allowed.internal",), allowed_ports=(443,))])
        d_nores = GatewayV2Dispatcher(
            retention_policy=rp, egress_policy=ep, route_selector=lambda p, b: "r-s3",
            route_account_resolver=lambda r: "acct-1", route_url_resolver=None,
            stream_transport=lambda *a: iter([]), transport_enforces_egress=True,
            require_auth=False, allow_unmasked=True, allow_unbudgeted=True, clock_ms=lambda: now_ms,
        )
        self.assertEqual(
            d_nores.dispatch("POST", "/v1/chat/completions", {"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": "hi"}]}, {}).body["error"]["code"],
            "EGRESS_DESTINATION_DENIED",
        )
        d_badhk = GatewayV2Dispatcher(
            retention_policy=rp, egress_policy=ep, route_selector=lambda p, b: "r-s3",
            route_account_resolver=lambda r: "acct-1", route_url_resolver=lambda r: "https://allowed.internal/v1/chat/completions",
            stream_transport=lambda *a: iter([]), stream_accounting_hooks={"reserve": lambda *a: "t"},
            transport_enforces_egress=True, require_auth=False, allow_unmasked=True, clock_ms=lambda: now_ms,
        )
        self.assertEqual(
            d_badhk.dispatch("POST", "/v1/chat/completions", {"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": "hi"}]}, {}).body["error"]["code"],
            "BUDGET_HOOKS_INCOMPLETE",
        )
        def _boom_settle(*a):
            raise RuntimeError("pg down")
        d_setfail = GatewayV2Dispatcher(
            retention_policy=rp, egress_policy=ep, route_selector=lambda p, b: "r-s3",
            route_account_resolver=lambda r: "acct-1", route_url_resolver=lambda r: "https://allowed.internal/v1/chat/completions",
            stream_transport=lambda *a: iter([{"id": "c1", "choices": [{"index": 0, "delta": {"content": "ok"}}]}]),
            stream_accounting_hooks={
                "reserve": lambda *a: "t", "dispatch": lambda *a: None, "release": lambda *a: None,
                "settle": _boom_settle, "mark_unknown_outcome": lambda *a: None,
            },
            transport_enforces_egress=True, require_auth=False, allow_unmasked=True, clock_ms=lambda: now_ms,
        )
        sf_res = d_setfail.dispatch("POST", "/v1/chat/completions", {"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": "hi"}]}, {})
        self.assertEqual(sf_res.status, 502)
        self.assertEqual(sf_res.body["error"]["code"], "STREAM_SETTLE_FAILED")


if __name__ == "__main__":
    unittest.main()
