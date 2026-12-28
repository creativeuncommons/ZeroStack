#!/usr/bin/env python3
"""
Gate G5 Release Qualification Test Suite (`v2.0.0` GA)
======================================================
Verifies:
1. `zerostack arb-report`: exact 7-state vocabulary, expiry -> `stale`, missing metadata -> `unverified`,
   Enterprise strict readiness gating, Markdown rendering, and `run_claims_audit()` negation handling.
2. `zerostack init --level 0..3`: progressive config generation, `..`/symlink refusal, overwrite refusal
   without `force=True`, `0o600` file permissions, zero hardcoded secrets, deterministic RFC 8785 manifest.
3. `zerostack migrate`: read-only inspect, v1.1 -> v2.0 additive upgrade with verified online backup,
   exact v1.1 row preservation, idempotency, refuse-data-loss rollback, SHA-256 verified backup restore,
   and corrupt/tampered backup rejection.
4. Real OS `SIGKILL` chaos recovery on paired `BudgetLedgerV2` + `AuditOutboxV2` SQLite WAL database.
5. Stable CLI `--json` contracts (`version`, `doctor`, `init`, `arb-report`, `migrate`) and exit codes.
6. AST zero-third-party-dependency check across all new Gate G5 Python modules.
"""

from __future__ import annotations

import ast
import json
import os
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parent.parent
if str(SUITE_ROOT) not in sys.path:
    sys.path.insert(0, str(SUITE_ROOT))

import zerostack
from zerostack import (
    AuditOutboxV2,
    BudgetLedgerV2,
    ControlEvidence,
    EvidenceState,
    InitScaffoldError,
    MigrationError,
    V2_TABLES,
    generate_arb_report,
    inspect_schema_version,
    rollback_v2_to_v1,
    run_claims_audit,
    scaffold_level,
    upgrade_v1_to_v2,
)
from zeromcp_jcs import jcs_sha256


class TestG5ReleaseQualification(unittest.TestCase):
    def test_version_is_2_0_0(self) -> None:
        self.assertEqual(zerostack.__version__, "2.1.0")

    def test_arb_report_7_states_and_expiry_rules(self) -> None:
        self.assertEqual(
            {s.value for s in EvidenceState},
            {"configured", "tested", "externally_attested", "absent", "failed", "stale", "unverified"},
        )
        now_ms = 1_800_000_000_000  # 2027-01-15T08:00:00Z
        # Expired external attestation downgrades to stale
        exp = ControlEvidence(
            "byok_aead_provider", "BYOK", EvidenceState.EXTERNALLY_ATTESTED, "ok",
            attestation_owner="secops", expires_at_utc="2025-01-01T00:00:00Z",
        ).resolved(now_ms=now_ms)
        self.assertEqual(exp.state, EvidenceState.STALE)

        # Missing owner downgrades to unverified
        miss = ControlEvidence(
            "byok_aead_provider", "BYOK", EvidenceState.EXTERNALLY_ATTESTED, "ok",
            attestation_owner="", expires_at_utc="2028-01-01T00:00:00Z",
        ).resolved(now_ms=now_ms)
        self.assertEqual(miss.state, EvidenceState.UNVERIFIED)

        # Valid external attestation stays externally_attested
        valid = ControlEvidence(
            "byok_aead_provider", "BYOK", EvidenceState.EXTERNALLY_ATTESTED, "ok",
            attestation_owner="secops@acme.example", expires_at_utc="2028-01-01T00:00:00Z",
        ).resolved(now_ms=now_ms)
        self.assertEqual(valid.state, EvidenceState.EXTERNALLY_ATTESTED)

        # Old test evidence downgrades to stale
        old_t = ControlEvidence(
            "killswitch_monotonic_lease", "KS", EvidenceState.TESTED, "ok",
            test_id="t1", tested_at_utc="2026-01-01T00:00:00Z",
        ).resolved(now_ms=now_ms, max_evidence_age_days=30)
        self.assertEqual(old_t.state, EvidenceState.STALE)

        # Enterprise profile without external attestations must NOT claim overall_ready=True
        rep_ent = generate_arb_report(
            deployment_profile="Enterprise Multi-Host VPC",
            now_ms=now_ms,
            external_attestations={
                "byok_aead_provider": {
                    "attestation_owner": "secops",
                    "expires_at_utc": "2025-01-01T00:00:00Z",
                }
            },
        )
        self.assertFalse(rep_ent.overall_ready)
        self.assertEqual(len(rep_ent.controls), 12)
        self.assertGreaterEqual(rep_ent.state_counts["stale"], 1)
        md = rep_ent.render_markdown()
        self.assertIn("Architecture Review Board (ARB) Report", md)
        self.assertIn("not cryptographic non-repudiation", md)

        # Future tested_at_utc and None attestation_owner must downgrade to unverified
        fut = ControlEvidence(
            "killswitch_monotonic_lease", "KS", EvidenceState.TESTED, "ok",
            test_id="t1", tested_at_utc="2099-01-01T00:00:00Z",
        ).resolved(now_ms=now_ms)
        self.assertEqual(fut.state, EvidenceState.UNVERIFIED)
        none_owner = ControlEvidence(
            "byok_aead_provider", "BYOK", EvidenceState.EXTERNALLY_ATTESTED, "ok",
            attestation_owner=None, expires_at_utc="2028-01-01T00:00:00Z",  # type: ignore[arg-type]
        ).resolved(now_ms=now_ms)
        self.assertEqual(none_owner.state, EvidenceState.UNVERIFIED)

        # Failed / malformed gauntlet receipt must propagate FAILED / UNVERIFIED
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "benchmarks").mkdir()
            (ws / "benchmarks" / "gauntlet_receipt.json").write_text(json.dumps({
                "overall_passed": False,
                "metadata": {"timestamp_utc": "2027-01-15T07:00:00Z"},
                "axes": {"axis7_v2_security_gauntlet": {"batteries": {"v3_killswitch": {"passed": False}}}},
            }), encoding="utf-8")
            rep_fail = generate_arb_report("Solo/Local", workspace_dir=ws, now_ms=now_ms)
            self.assertFalse(rep_fail.overall_ready)
            ks_ctrl = next(c for c in rep_fail.controls if c.control_id == "killswitch_monotonic_lease")
            self.assertEqual(ks_ctrl.state, EvidenceState.FAILED)

            # Unexpanded ${VAR} placeholder in config must NOT count as configured
            cfg = ws / "cfg"
            cfg.mkdir()
            (cfg / "identity_profile.json").write_text('{"tenant_id":"${TENANT_ID}"}', encoding="utf-8")
            (ws / "benchmarks" / "gauntlet_receipt.json").write_text('{"overall_passed": "false"}', encoding="utf-8")
            rep_bad = generate_arb_report("Solo/Local", workspace_dir=ws, config_dir=cfg, now_ms=now_ms)
            idp_ctrl = next(c for c in rep_bad.controls if c.control_id == "external_idp_obo")
            self.assertEqual(idp_ctrl.state, EvidenceState.UNVERIFIED)
            b2_ctrl = next(c for c in rep_bad.controls if c.control_id == "budget_ledger_i128")
            self.assertEqual(b2_ctrl.state, EvidenceState.UNVERIFIED)

            # External attestation MUST NEVER mask FAILED evidence
            (ws / "benchmarks" / "gauntlet_receipt.json").write_text(json.dumps({
                "overall_passed": False,
                "metadata": {"timestamp_utc": "2027-01-15T07:00:00Z"},
                "axes": {"axis7_v2_security_gauntlet": {"batteries": {"v3_killswitch": {"passed": False}}}},
            }), encoding="utf-8")
            rep_mask = generate_arb_report(
                "Solo/Local", workspace_dir=ws, now_ms=now_ms,
                external_attestations={"killswitch_monotonic_lease": {
                    "attestation_owner": "secops@acme.example",
                    "expires_at_utc": "2028-01-01T00:00:00Z",
                }},
            )
            self.assertFalse(rep_mask.overall_ready)
            ks_m = next(c for c in rep_mask.controls if c.control_id == "killswitch_monotonic_lease")
            self.assertEqual(ks_m.state, EvidenceState.FAILED)

            # Empty `{}` config rejected semantically
            (cfg / "egress_policy.json").write_text("{}", encoding="utf-8")
            rep_emp = generate_arb_report("Solo/Local", workspace_dir=ws, config_dir=cfg, now_ms=now_ms)
            eg_ctrl = next(c for c in rep_emp.controls if c.control_id == "egress_policy_pinning")
            self.assertNotEqual(eg_ctrl.state, EvidenceState.CONFIGURED)

            # Missing gauntlet receipt defaults test-backed controls to UNVERIFIED AND blocks Solo/Local readiness
            (ws / "benchmarks" / "gauntlet_receipt.json").unlink()
            rep_no_g = generate_arb_report("Solo/Local", workspace_dir=ws, now_ms=now_ms)
            self.assertFalse(rep_no_g.overall_ready)
            self.assertEqual(
                next(c for c in rep_no_g.controls if c.control_id == "budget_ledger_i128").state,
                EvidenceState.UNVERIFIED,
            )

            # Malformed receipt with explicit battery failure preserves FAILED
            (ws / "benchmarks" / "gauntlet_receipt.json").write_text(json.dumps({
                "overall_passed": "false",
                "metadata": {"timestamp_utc": "2027-01-15T07:00:00Z"},
                "axes": {"axis7_v2_security_gauntlet": {"batteries": {"v3_killswitch": {"passed": False}}}},
            }), encoding="utf-8")
            rep_malf = generate_arb_report("Solo/Local", workspace_dir=ws, now_ms=now_ms)
            self.assertFalse(rep_malf.overall_ready)
            self.assertEqual(
                next(c for c in rep_malf.controls if c.control_id == "killswitch_monotonic_lease").state,
                EvidenceState.FAILED,
            )

            # external_idp with HS256 and registry.lock.json bad metadata_sha256 rejected
            (cfg / "identity_profile.json").write_text(json.dumps({
                "absent_groups_means_empty": False,
                "trust_domains": {"external_idp": {"allowed_algs": ["HS256"], "iss": "https://a", "aud": "b", "tenant_id": "t", "jwks_url": "https://j"}},
            }), encoding="utf-8")
            (cfg / "registry.lock.json").write_text(json.dumps({
                "unclassified_policy": "DENY",
                "tools": {"t@1.0.0": {"name": "t", "version": "1.0.0", "description": "d", "input_schema": {}, "metadata_sha256": "0" * 64}},
            }), encoding="utf-8")
            rep_cfg = generate_arb_report("Solo/Local", workspace_dir=ws, config_dir=cfg, now_ms=now_ms)
            self.assertEqual(next(c for c in rep_cfg.controls if c.control_id == "external_idp_obo").state, EvidenceState.UNVERIFIED)
            self.assertEqual(next(c for c in rep_cfg.controls if c.control_id == "tool_registry_lockfile").state, EvidenceState.UNVERIFIED)

    def test_claims_audit_flags_overclaims_and_allows_negations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.md"
            bad.write_text("Our tool provides cryptographic non-repudiation and hmac encryption.\n", encoding="utf-8")
            bypass = Path(td) / "bypass.md"
            bypass.write_text("Provides cryptographic\nnon-repudiation with no setup required.\n", encoding="utf-8")
            good = Path(td) / "good.md"
            good.write_text("HMAC receipts provide integrity, not cryptographic non-repudiation. Never claim full GDPR compliance.\n", encoding="utf-8")
            r_bad = run_claims_audit([bad])
            self.assertFalse(r_bad.passed)
            self.assertEqual({f.code for f in r_bad.findings}, {"NON_REPUDIATION_CLAIM", "HMAC_ENCRYPTION_CLAIM"})
            r_byp = run_claims_audit([bypass])
            self.assertFalse(r_byp.passed)
            self.assertIn("NON_REPUDIATION_CLAIM", {f.code for f in r_byp.findings})
            r_good = run_claims_audit([good])
            self.assertTrue(r_good.passed)
            # Empty input, blank file, comma-negated/not-only/U+2011/HTML bypasses, and missing file must fail closed
            blank = Path(td) / "blank.md"
            blank.write_text("   \n\n  ", encoding="utf-8")
            comma = Path(td) / "comma.md"
            comma.write_text("With no setup, ZeroStack provides **cryptographic non-repudiation**.\n", encoding="utf-8")
            not_only = Path(td) / "not_only.md"
            not_only.write_text("ZeroStack not only provides cryptographic non\u2011repudiation, it is HMAC-encrypted and fully GDPR compliant.\n", encoding="utf-8")
            r_no = run_claims_audit([not_only])
            self.assertFalse(r_no.passed)
            self.assertEqual({f.code for f in r_no.findings}, {"NON_REPUDIATION_CLAIM", "HMAC_ENCRYPTION_CLAIM", "GUARANTEED_GDPR_CLAIM"})
            self.assertFalse(run_claims_audit([comma]).passed)
            self.assertFalse(run_claims_audit([blank]).passed)
            self.assertFalse(run_claims_audit([]).passed)
            self.assertFalse(run_claims_audit([Path(td) / "missing.md"]).passed)

    def test_init_scaffold_levels_security_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            expected_counts = {0: 4, 1: 7, 2: 9, 3: 12}
            for lvl, count in expected_counts.items():
                dest = Path(td) / f"lvl_{lvl}"
                res = scaffold_level(dest, lvl)
                self.assertEqual(res.level, lvl)
                self.assertEqual(len(res.files_written), count)
                manifest = json.loads((dest / "zerostack.manifest.json").read_text(encoding="utf-8"))
                body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
                self.assertEqual(manifest["manifest_sha256"], jcs_sha256(body))
                # Permissions 0o600 and no literal secret keys
                for fn in res.files_written:
                    p = dest / fn
                    if sys.platform != "win32":
                        mode = stat.S_IMODE(p.stat().st_mode)
                        self.assertEqual(mode, 0o600, f"{fn} mode was {oct(mode)}")
                    txt = p.read_text(encoding="utf-8")
                    self.assertNotIn("sk-live-", txt)
                    self.assertNotIn("ghp_", txt)

            # Refuse overwrite without force=True
            with self.assertRaises(InitScaffoldError) as ctx:
                scaffold_level(Path(td) / "lvl_0", 0)
            self.assertEqual(ctx.exception.code, "INIT_FILE_EXISTS")
            # Force succeeds
            scaffold_level(Path(td) / "lvl_0", 0, force=True)

            # Reject path traversal and symlink target
            with self.assertRaises(InitScaffoldError) as ctx:
                scaffold_level(Path(td) / "a" / ".." / "b", 0)
            self.assertEqual(ctx.exception.code, "INIT_UNSAFE_PATH")

            link = Path(td) / "sym"
            os.symlink(Path(td) / "lvl_0", link)
            with self.assertRaises(InitScaffoldError) as ctx:
                scaffold_level(link, 0, force=True)
            self.assertEqual(ctx.exception.code, "INIT_UNSAFE_PATH")

            # Reject invalid level
            with self.assertRaises(InitScaffoldError) as ctx:
                scaffold_level(Path(td) / "bad", 4)
            self.assertEqual(ctx.exception.code, "INIT_INVALID_LEVEL")

    def test_migration_upgrade_idempotency_and_safe_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "legacy.db"
            bdir = Path(td) / "backups"
            # Seed synthetic v1.1 database
            c = sqlite3.connect(str(db))
            c.execute("CREATE TABLE loop_runs (run_id TEXT PRIMARY KEY, status TEXT)")
            c.execute("INSERT INTO loop_runs VALUES ('r1', 'completed'), ('r2', 'completed')")
            c.commit()
            c.close()

            pre = inspect_schema_version(db)
            self.assertEqual(pre["schema_version"], "v1.1")
            self.assertTrue(pre["integrity_ok"])

            # Upgrade
            rec = upgrade_v1_to_v2(db, backup_dir=bdir, single_coordinator=True)
            self.assertEqual(rec.from_version, "v1.1")
            self.assertEqual(rec.to_version, "v2.0")
            self.assertFalse(rec.already_migrated)
            self.assertTrue(rec.integrity_ok)
            self.assertEqual(rec.v1_rows_preserved, {"loop_runs": 2})
            self.assertIsNotNone(rec.backup_path)
            self.assertIsNotNone(rec.backup_sha256)

            # Idempotent re-run
            rec2 = upgrade_v1_to_v2(db, backup_dir=bdir, single_coordinator=True)
            self.assertTrue(rec2.already_migrated)

            # Insert v2.0 row -> rollback without force MUST refuse (and without WAL attestation -> SQLITE_WAL_UNSAFE)
            ledger = BudgetLedgerV2(str(db), single_coordinator=True)
            ledger.configure_scope("org", "acme", 5000)
            ledger.close()

            with self.assertRaises(MigrationError) as ctx:
                rollback_v2_to_v1(db, single_coordinator=True)
            self.assertEqual(ctx.exception.code, "MIGRATION_DATA_LOSS_REFUSED")

            # Tampered expected SHA-256 MUST fail closed
            with self.assertRaises(MigrationError) as ctx:
                rollback_v2_to_v1(
                    db,
                    backup_path=rec.backup_path,
                    expected_backup_sha256="0" * 64,
                    force_restore_backup=True,
                    single_coordinator=True,
                )
            self.assertEqual(ctx.exception.code, "MIGRATION_BACKUP_SHA_MISMATCH")

            # Backup carrying adjacent -wal sidecar MUST be rejected
            wal_side = Path(str(rec.backup_path) + "-wal")
            wal_side.write_bytes(b"fake-wal")
            try:
                with self.assertRaises(MigrationError) as ctx:
                    rollback_v2_to_v1(
                        db,
                        backup_path=rec.backup_path,
                        expected_backup_sha256=rec.backup_sha256,
                        force_restore_backup=True,
                        single_coordinator=True,
                    )
                self.assertEqual(ctx.exception.code, "MIGRATION_BACKUP_SIDECAR_UNSAFE")
            finally:
                wal_side.unlink()

            # Passing backup_path without force_restore_backup MUST fail
            with self.assertRaises(MigrationError) as ctx:
                rollback_v2_to_v1(db, backup_path=rec.backup_path, single_coordinator=True)
            self.assertEqual(ctx.exception.code, "MIGRATION_INVALID_ARG")

            # Runtime AuditOutboxV2, HITLApprovalStore, KillswitchController/Client open cleanly on migrated schema
            l_chk = BudgetLedgerV2(str(db), single_coordinator=True)
            o_chk = AuditOutboxV2(budget_ledger=l_chk, allow_plaintext_local=True)
            h_chk = zerostack.HITLApprovalStore(l_chk, default_deployment_profile="Solo/Local")
            ks_chk = zerostack.KillswitchController(b"k" * 32, "ks1", db_path=str(db), single_coordinator=True)
            ks_cli = zerostack.KillswitchClient({"ks1": b"k" * 32}, high_water_db_path=str(db), single_coordinator=True)
            ks_cli.apply_envelope(ks_chk.issue_heartbeat("global", "all", lease_duration_ms=60_000))
            self.assertTrue(o_chk.verify_chain().chain_integrity_ok)
            self.assertTrue(ks_cli.check({"global": "all"}).allowed)
            self.assertIsNotNone(h_chk)
            if getattr(ks_cli, "_hw_conn", None) is not None:
                ks_cli._hw_conn.close()
            ks_chk.close()
            o_chk.close()
            l_chk.close()

            # Inspecting the backup MUST NOT create -wal/-shm sidecars (journal_mode=DELETE)
            bak_info = inspect_schema_version(rec.backup_path)
            self.assertEqual(bak_info["schema_version"], "v1.1")
            self.assertFalse(Path(str(rec.backup_path) + "-wal").exists())
            self.assertFalse(Path(str(rec.backup_path) + "-shm").exists())

            # Verified backup restore cleanly restores v1.1 rows & removes v2.0 tables
            rb = rollback_v2_to_v1(
                db,
                backup_path=rec.backup_path,
                expected_backup_sha256=rec.backup_sha256,
                force_restore_backup=True,
                single_coordinator=True,
            )
            self.assertTrue(rb.integrity_ok)
            self.assertIsNotNone(rb.safety_backup_path)
            after = inspect_schema_version(db)
            self.assertEqual(after["schema_version"], "v1.1")
            self.assertEqual(after["row_counts"]["loop_runs"], 2)
            for t in V2_TABLES:
                self.assertNotIn(t, after["tables"])

            # Corrupt backup bytes MUST fail MIGRATION_BACKUP_CORRUPT when digest matches corrupt file
            corrupt_b = bdir / "corrupt.db"
            corrupt_b.write_bytes(b"not a valid sqlite database file at all")
            import hashlib as _hl
            c_sha = _hl.sha256(corrupt_b.read_bytes()).hexdigest()
            with self.assertRaises(MigrationError) as ctx:
                rollback_v2_to_v1(
                    db,
                    backup_path=corrupt_b,
                    expected_backup_sha256=c_sha,
                    force_restore_backup=True,
                    single_coordinator=True,
                )
            self.assertEqual(ctx.exception.code, "MIGRATION_BACKUP_CORRUPT")

            # Empty-v2 drop rollback refuses unknown v3.0 metadata rows
            upgrade_v1_to_v2(db, backup_dir=bdir, single_coordinator=True)
            mc = sqlite3.connect(str(db))
            mc.execute("INSERT INTO zs_schema_migrations (from_version, to_version, applied_at_ms) VALUES ('v2.0', 'v3.0', 2)")
            mc.commit()
            mc.close()
            with self.assertRaises(MigrationError) as ctx:
                rollback_v2_to_v1(db, single_coordinator=True)
            self.assertEqual(ctx.exception.code, "MIGRATION_UNSUPPORTED_VERSION")
            mc = sqlite3.connect(str(db))
            mc.execute("DELETE FROM zs_schema_migrations WHERE to_version = 'v3.0'")
            mc.commit()
            mc.close()

            # Empty-v2 drop rollback succeeds without force
            rb_empty = rollback_v2_to_v1(db, single_coordinator=True)
            self.assertEqual(rb_empty.mode, "drop_empty_v2")
            self.assertTrue(rb_empty.integrity_ok)
            self.assertEqual(inspect_schema_version(db)["schema_version"], "v1.1")

    def test_sigkill_chaos_paired_budget_and_outbox(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(os.path.realpath(td), "chaos.db")
            ledger = BudgetLedgerV2(db, single_coordinator=True)
            outbox = AuditOutboxV2(budget_ledger=ledger, allow_plaintext_local=True)
            ledger.configure_scope("org", "chaos", 5000)
            outbox.append(event_type="INIT", tenant_id="chaos", actor_principal="agent:chaos:boot", payload={"step": 0})
            outbox.close()
            ledger.close()

            # Child commits 5 paired ops, then holds an uncommitted tx and gets SIGKILLed
            script = f"""
import os, signal, sys
sys.path.insert(0, {str(SUITE_ROOT)!r})
from zerostack import BudgetLedgerV2, AuditOutboxV2
ledger = BudgetLedgerV2({db!r}, single_coordinator=True)
outbox = AuditOutboxV2(budget_ledger=ledger, allow_plaintext_local=True)
for i in range(1, 6):
    r = ledger.reserve({{"org": "chaos"}}, 200, idempotency_key=f"ok_{{i}}")
    ledger.mark_dispatched(r.reservation_id, audit_intent={{"i": i}})
    ledger.settle(r.reservation_id, 100)
    with ledger.atomic_tx() as tx:
        outbox.append_in_tx(tx, event_type="OK", tenant_id="chaos", actor_principal="agent:chaos:w", payload={{"i": i}})
# Now open uncommitted tx mutating BOTH budget AND outbox, then SIGKILL self
with ledger.atomic_tx() as tx:
    r_ghost = ledger.reserve({{"org": "chaos"}}, 300, idempotency_key="ghost_res")
    outbox.append_in_tx(tx, event_type="UNCOMMITTED", tenant_id="chaos", actor_principal="agent:chaos:w", payload={{"bad": True, "res": r_ghost.reservation_id}})
    if hasattr(signal, "SIGKILL"):
        os.kill(os.getpid(), signal.SIGKILL)
    else:
        os._exit(137)
"""
            proc = subprocess.run([sys.executable, "-c", script], timeout=15)
            if hasattr(signal, "SIGKILL"):
                self.assertEqual(proc.returncode, -signal.SIGKILL)
            else:
                self.assertEqual(proc.returncode, 137)

            # Reopen and assert exact conservation & intact audit chain with zero uncommitted ghost rows
            l2 = BudgetLedgerV2(db, single_coordinator=True)
            o2 = AuditOutboxV2(budget_ledger=l2, allow_plaintext_local=True)
            try:
                snap = l2.get_scope_balance("org", "chaos")
                self.assertEqual(snap["committed_micro_usd"], 500)
                self.assertEqual(snap["reserved_micro_usd"], 0)
                ver = o2.verify_chain()
                self.assertTrue(ver.chain_integrity_ok)
                self.assertEqual(ver.total_events, 6)  # 1 INIT + 5 OK; UNCOMMITTED vanished
                self.assertEqual(ver.missing_unexplained_count, 0)
                info = inspect_schema_version(db)
                self.assertTrue(info["integrity_ok"])
            finally:
                o2.close()
                l2.close()

    def test_cli_json_contracts_and_exit_codes(self) -> None:
        cli = str(SUITE_ROOT / "zerostack" / "cli.py")
        v = subprocess.run([sys.executable, cli, "version", "--json"], text=True, capture_output=True, timeout=15)
        self.assertEqual(v.returncode, 0)
        v_obj = json.loads(v.stdout)
        self.assertEqual(v_obj["version"], "2.1.0")
        self.assertEqual(v_obj["runtime_dependencies"], 0)

        d = subprocess.run([sys.executable, cli, "doctor", "--json"], text=True, capture_output=True, timeout=20)
        self.assertEqual(d.returncode, 0)
        d_obj = json.loads(d.stdout)
        self.assertTrue(d_obj["all_passed"])
        self.assertEqual(len(d_obj["checks"]), 11)

        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "cfg"
            i = subprocess.run([sys.executable, cli, "init", "--level", "2", "--dir", str(cfg), "--json"], text=True, capture_output=True, timeout=15)
            self.assertEqual(i.returncode, 0)
            i_obj = json.loads(i.stdout)
            self.assertEqual(i_obj["level"], 2)
            self.assertEqual(len(i_obj["files_written"]), 9)

            a_strict = subprocess.run([
                sys.executable, cli, "arb-report",
                "--profile", "Enterprise Multi-Host VPC",
                "--config-dir", str(cfg),
                "--strict",
            ], text=True, capture_output=True, timeout=15)
            self.assertEqual(a_strict.returncode, 1)
            a_obj = json.loads(a_strict.stdout)
            self.assertFalse(a_obj["overall_ready"])

            db = Path(td) / "cli.db"
            c = sqlite3.connect(str(db))
            c.execute("CREATE TABLE t1 (id INTEGER PRIMARY KEY)")
            c.execute("INSERT INTO t1 VALUES (1)")
            c.commit()
            c.close()
            m_up = subprocess.run([
                sys.executable, cli, "migrate", "upgrade",
                "--db", str(db), "--single-coordinator", "--json",
            ], text=True, capture_output=True, timeout=15)
            self.assertEqual(m_up.returncode, 0)
            m_obj = json.loads(m_up.stdout)
            self.assertEqual(m_obj["to_version"], "v2.0")

    def test_runtime_ddl_parity_all_9_v2_tables(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mig_db = Path(td) / "migrated.db"
            rt_db = Path(td) / "runtime.db"
            c = sqlite3.connect(str(mig_db))
            c.execute("CREATE TABLE legacy_keep (id INTEGER PRIMARY KEY)")
            c.commit()
            c.close()
            upgrade_v1_to_v2(mig_db, single_coordinator=True)

            # Initialize fresh DB through live runtime modules
            l = BudgetLedgerV2(str(rt_db), single_coordinator=True)
            o = AuditOutboxV2(budget_ledger=l, allow_plaintext_local=True)
            _ = zerostack.HITLApprovalStore(l, default_deployment_profile="Solo/Local")
            ks = zerostack.KillswitchController(b"k" * 32, "ks1", db_path=str(rt_db), single_coordinator=True)
            kc = zerostack.KillswitchClient({"ks1": b"k" * 32}, high_water_db_path=str(rt_db), single_coordinator=True)
            if getattr(kc, "_hw_conn", None) is not None:
                kc._hw_conn.close()
            ks.close()
            o.close()
            l.close()

            mc = sqlite3.connect(str(mig_db))
            rc = sqlite3.connect(str(rt_db))
            try:
                for t in V2_TABLES:
                    m_info = [(r[1], r[2], r[3], r[5]) for r in mc.execute(f"PRAGMA table_info({t})").fetchall()]
                    r_info = [(r[1], r[2], r[3], r[5]) for r in rc.execute(f"PRAGMA table_info({t})").fetchall()]
                    # Normalize SQLite type synonym INTEGER vs BIGINT if needed
                    norm = lambda rows: [(n, "INT" if ty.upper() in ("INTEGER", "BIGINT") else ty.upper(), nn, pk) for n, ty, nn, pk in rows]
                    self.assertEqual(norm(m_info), norm(r_info), f"DDL mismatch on table {t}")
            finally:
                mc.close()
                rc.close()

    def test_zero_third_party_imports_in_g5_modules(self) -> None:
        stdlib = set(sys.stdlib_module_names)
        allowed_local = {"zeromcp_jcs", "zeromcp_identity", "ecosystem_loader", "zerostack"}
        targets = [
            SUITE_ROOT / "zerostack" / "arb_report.py",
            SUITE_ROOT / "zerostack" / "init_scaffold.py",
            SUITE_ROOT / "zerostack" / "migration_v2.py",
            SUITE_ROOT / "zerostack" / "cli.py",
            SUITE_ROOT / "zerostack" / "doctor.py",
            SUITE_ROOT / "benchmarks" / "v2_sla_benchmarks.py",
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top not in stdlib and top not in allowed_local and top not in {"convergence_agent"}:
                            self.fail(f"{path.name}: unexpected non-stdlib import {top!r}")
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    top = node.module.split(".")[0]
                    if top not in stdlib and top not in allowed_local and top not in {"convergence_agent"}:
                        self.fail(f"{path.name}: unexpected non-stdlib import {top!r}")


if __name__ == "__main__":
    unittest.main()
