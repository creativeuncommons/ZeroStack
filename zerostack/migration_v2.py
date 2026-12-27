#!/usr/bin/env python3
"""
ZeroStack v2.0 — SQLite v1.1 -> v2.0 Migration & Verified Rollback (`zerostack migrate`)
=========================================================================================
Pure Python standard library implementation conforming to ADR-018 §5 (Gate G5):
- `inspect_schema_version()`: read-only inspection returning `empty` | `v1.1` | `v2.0` |
  `partial_v2` | `incompatible`, tables, row counts, schema errors, and `PRAGMA integrity_check`.
- `upgrade_v1_to_v2()`:
  * Rejects symlinked DB/backup targets and path traversal BEFORE resolution.
  * Enforces SQLite WAL-reset safety (`>=3.51.3`, `3.50.x>=3.50.7`, `3.44.x>=3.44.6`,
    or strict-bool `single_coordinator=True` / `vendor_backport_attested=True`).
  * Creates an exclusive `0o600` online backup via `conn.backup()` with SHA-256 digest
    while holding a write transaction (`BEGIN IMMEDIATE`) so backup, row baseline, DDL,
    and pre-commit integrity/row verification share one consistent boundary.
  * Adds exact runtime v2.0 tables (`zs_schema_migrations`, `budget_scopes`,
    `budget_reservations`, `budget_nonces`, `budget_audit_intents`,
    `audit_chain_events`, `audit_erasable_payloads`, `hitl_proposals`,
    `killswitch_states`, `ks_high_water`) without modifying v1.1 rows.
  * Validates actual column sets before certifying `v2.0` (including idempotent reruns).
- `rollback_v2_to_v1()`:
  * Enforces the same SQLite WAL-reset safety gate before mutating state.
  * Rejects `--backup-path` unless `force_restore_backup=True`.
  * Default mode (`force_restore_backup=False`) acquires `BEGIN IMMEDIATE` FIRST,
    then inspects tables, counts rows, refuses `MIGRATION_DATA_LOSS_REFUSED` if ANY
    v2.0 table holds rows, and drops tables atomically within that transaction.
  * Backup restore mode (`force_restore_backup=True`):
    - Rejects backups carrying adjacent `-wal`/`-shm` sidecars (`MIGRATION_BACKUP_SIDECAR_UNSAFE`).
    - Copies the backup to an isolated `0o600` temp file with no sidecars, hashes and
      integrity-checks THAT immutable copy (closing sidecar/TOCTOU digest bypasses).
    - Captures an exclusive pre-restore safety backup of the live DB.
    - Restores directly through SQLite's online backup API into the live locked DB
      (never unlinking `-wal`/`-shm` under live connections).
    - Reports exact `tables_removed` computed from pre- vs post-restore schema.

Zero third-party dependencies: 100% Python standard library.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

V2_TABLES: Tuple[str, ...] = (
    "budget_scopes",
    "budget_reservations",
    "budget_nonces",
    "budget_audit_intents",
    "audit_chain_events",
    "audit_erasable_payloads",
    "hitl_proposals",
    "killswitch_states",
    "ks_high_water",
)

_V2_META_TABLE = "zs_schema_migrations"

_REQUIRED_COLUMNS: Dict[str, Set[str]] = {
    "budget_scopes": {"scope_type", "scope_id", "limit_micro_usd", "committed_micro_usd", "reserved_micro_usd", "breaker_tripped", "updated_at_ms"},
    "budget_reservations": {"reservation_id", "idempotency_key", "state", "reserved_micro_usd", "actual_micro_usd", "released_micro_usd", "overrun", "breaker_tripped", "scopes_json", "created_at_ms", "expires_at_ms", "updated_at_ms", "settled_at_ms", "audit_intent_sha256", "reconciliation_note"},
    "budget_nonces": {"nonce", "reservation_id", "consumed_at_ms"},
    "budget_audit_intents": {"intent_id", "reservation_id", "intent_sha256", "payload_json", "created_at_ms"},
    "audit_chain_events": {"seq_no", "event_id", "tenant_id", "event_class", "event_type", "actor_principal", "occurred_at_ms", "salted_payload_digest", "tombstone_target_event_id", "prev_hash", "event_hash", "export_state", "export_attempts", "next_attempt_at_ms", "claim_token", "claim_expires_at_ms", "last_export_error"},
    "audit_erasable_payloads": {"event_id", "tenant_id", "salt_b64", "payload_blob", "is_byok_encrypted", "erased_at_ms"},
    "hitl_proposals": {"proposal_id", "tenant_id", "requester_principal", "tool_name", "tool_version", "action_sha256", "action_json", "immutable_ref_uri", "immutable_ref_sha256", "vault_policy", "status", "created_at_ms", "expires_at_ms", "estimated_micro_usd", "scopes_json", "executed_reservation_id", "initiating_human", "autonomous_owner_principal"},
    "killswitch_states": {"scope_key", "scope_type", "scope_id", "active_killed", "generation", "reason", "state_digest", "updated_at_ms"},
    "ks_high_water": {"scope_key", "generation", "active_killed", "issued_at_ms", "state_digest"},
}


class MigrationError(RuntimeError):
    """Raised when migration or rollback fails closed to protect authoritative state."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class MigrationReceipt:
    db_path: str
    from_version: str
    to_version: str
    already_migrated: bool
    backup_path: Optional[str]
    backup_sha256: Optional[str]
    tables_created: Tuple[str, ...]
    v1_rows_preserved: Dict[str, int]
    integrity_ok: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "db_path": self.db_path,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "already_migrated": self.already_migrated,
            "backup_path": self.backup_path,
            "backup_sha256": self.backup_sha256,
            "tables_created": list(self.tables_created),
            "v1_rows_preserved": dict(self.v1_rows_preserved),
            "integrity_ok": self.integrity_ok,
        }


@dataclass(frozen=True)
class RollbackReceipt:
    db_path: str
    mode: str  # "drop_empty_v2" | "restore_backup"
    restored_from: Optional[str]
    safety_backup_path: Optional[str]
    tables_removed: Tuple[str, ...]
    integrity_ok: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "db_path": self.db_path,
            "mode": self.mode,
            "restored_from": self.restored_from,
            "safety_backup_path": self.safety_backup_path,
            "tables_removed": list(self.tables_removed),
            "integrity_ok": self.integrity_ok,
        }


def _is_sqlite_wal_reset_safe(sqlite_version: Optional[str] = None) -> bool:
    raw = sqlite_version or sqlite3.sqlite_version
    nums: List[int] = []
    for p in raw.split(".")[:3]:
        m = re.match(r"^([0-9]+)", p)
        nums.append(int(m.group(1)) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    maj, mino, pat = nums[0], nums[1], nums[2]
    return (maj, mino, pat) >= (3, 51, 3) or (maj == 3 and mino == 50 and pat >= 7) or (maj == 3 and mino == 44 and pat >= 6)


def _check_wal_reset_safety(single_coordinator: bool, vendor_backport_attested: bool) -> None:
    if type(single_coordinator) is not bool or type(vendor_backport_attested) is not bool:
        raise MigrationError("MIGRATION_INVALID_ARG", "single_coordinator and vendor_backport_attested must be strict bools")
    if not (_is_sqlite_wal_reset_safe() or single_coordinator or vendor_backport_attested):
        raise MigrationError(
            "SQLITE_WAL_UNSAFE",
            f"SQLite {sqlite3.sqlite_version} is outside patched WAL-reset branches; pass single_coordinator=True or vendor_backport_attested=True",
        )


def _reject_symlink_path(raw: str | Path, label: str) -> Path:
    p = Path(raw)
    if ".." in p.parts:
        raise MigrationError("MIGRATION_UNSAFE_PATH", f"{label} must not contain '..'")
    if p.is_symlink():
        raise MigrationError("MIGRATION_UNSAFE_PATH", f"{label} must not be a symlink")
    # Walk existing ancestors relative to absolute (non-resolved) path?
    # Note: macOS `/var` -> `/private/var` is a standard OS symlink; only reject user-provided leaf symlink.
    if os.path.islink(str(p)):
        raise MigrationError("MIGRATION_UNSAFE_PATH", f"{label} must not be a symlink")
    return p


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _create_exclusive_0600_file(target: Path) -> None:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    try:
        fd = os.open(str(target), flags, 0o600)
    except FileExistsError as exc:
        raise MigrationError("MIGRATION_BACKUP_EXISTS", f"Refusing to overwrite existing backup: {target.name}") from exc
    os.close(fd)
    if os.name == "posix":
        os.chmod(str(target), 0o600)


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _list_user_tables(conn: sqlite3.Connection) -> List[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name"
    ).fetchall()
    return [str(r[0]) for r in rows]


def _table_columns(conn: sqlite3.Connection, table: str) -> Set[str]:
    rows = conn.execute(f"PRAGMA table_info({_quote_ident(table)});").fetchall()
    return {str(r[1]) for r in rows}


def _validate_v2_schema(conn: sqlite3.Connection, tables: Set[str]) -> List[str]:
    errors: List[str] = []
    for t in V2_TABLES:
        if t not in tables:
            errors.append(f"missing_table:{t}")
            continue
        rows = conn.execute(f"PRAGMA table_info({_quote_ident(t)});").fetchall()
        cols = {str(r[1]) for r in rows}
        pks = {str(r[1]) for r in rows if int(r[5]) > 0}
        missing = sorted(_REQUIRED_COLUMNS[t] - cols)
        if missing:
            errors.append(f"missing_columns:{t}:{','.join(missing)}")
        if t == "budget_nonces" and "nonce" not in pks:
            errors.append("missing_pk:budget_nonces.nonce")
        if t == "budget_scopes" and not {"scope_type", "scope_id"}.issubset(pks):
            errors.append("missing_pk:budget_scopes")
        if t == "audit_chain_events" and "seq_no" not in pks:
            errors.append("missing_pk:audit_chain_events.seq_no")
        if t == "ks_high_water" and "scope_key" not in pks:
            errors.append("missing_pk:ks_high_water.scope_key")
        if t == "budget_reservations":
            idx_rows = conn.execute("PRAGMA index_list('budget_reservations');").fetchall()
            has_unique_idem = False
            for ir in idx_rows:
                if int(ir[2]) == 1:  # unique
                    ic = [str(x[2]) for x in conn.execute(f"PRAGMA index_info({_quote_ident(str(ir[1]))});").fetchall()]
                    if ic == ["idempotency_key"]:
                        has_unique_idem = True
                        break
            if not has_unique_idem:
                errors.append("missing_unique:budget_reservations.idempotency_key")
    return errors


def _check_integrity(conn: sqlite3.Connection) -> bool:
    row = conn.execute("PRAGMA integrity_check;").fetchone()
    return bool(row and str(row[0]).lower() == "ok")


def inspect_schema_version(db_path: str | Path) -> Dict[str, Any]:
    """Read-only inspection of a SQLite database's ZeroStack schema version & integrity."""
    raw_p = _reject_symlink_path(db_path, "db_path")
    if not raw_p.is_file():
        raise MigrationError("MIGRATION_DB_NOT_FOUND", f"Database file not found: {raw_p.name}")
    p = raw_p.resolve()
    try:
        conn = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True, timeout=5.0)
    except sqlite3.Error as exc:
        raise MigrationError("MIGRATION_SQLITE_ERROR", f"Failed to open DB read-only: {exc}") from exc
    try:
        conn.execute("BEGIN;")
        try:
            tables = _list_user_tables(conn)
            table_set = set(tables)
            integrity_ok = _check_integrity(conn)
            counts = {
                t: int(conn.execute(f"SELECT COUNT(*) FROM {_quote_ident(t)}").fetchone()[0])
                for t in tables
            }
        finally:
            if conn.in_transaction:
                conn.execute("COMMIT;")
        schema_errors: List[str] = []
        present_v2 = [t for t in V2_TABLES if t in table_set]
        if not tables:
            ver = "empty"
        elif _V2_META_TABLE in table_set:
            row = conn.execute(
                f"SELECT to_version FROM {_V2_META_TABLE} ORDER BY id DESC LIMIT 1"
            ).fetchone()
            meta_ver = str(row[0]) if row else ""
            if meta_ver and meta_ver != "v2.0":
                ver = meta_ver
                schema_errors.append(f"unsupported_meta_version:{meta_ver}")
            else:
                schema_errors = _validate_v2_schema(conn, table_set)
                ver = "v2.0" if (not schema_errors and meta_ver == "v2.0") else "incompatible"
        elif len(present_v2) == len(V2_TABLES):
            schema_errors = _validate_v2_schema(conn, table_set)
            ver = "v2.0" if not schema_errors else "incompatible"
        elif present_v2:
            schema_errors = _validate_v2_schema(conn, table_set)
            ver = "partial_v2"
        else:
            ver = "v1.1"
        return {
            "schema_version": ver,
            "tables": tables,
            "row_counts": counts,
            "schema_errors": schema_errors,
            "integrity_ok": integrity_ok,
        }
    except sqlite3.Error as exc:
        raise MigrationError("MIGRATION_SQLITE_ERROR", f"SQLite inspection failed: {exc}") from exc
    finally:
        conn.close()


_V2_DDL: Tuple[Tuple[str, str], ...] = (
    (_V2_META_TABLE, f"""
        CREATE TABLE IF NOT EXISTS {_V2_META_TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_version TEXT NOT NULL,
            to_version TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL,
            backup_path TEXT,
            backup_sha256 TEXT
        )
    """),
    ("budget_scopes", """
        CREATE TABLE IF NOT EXISTS budget_scopes (
            scope_type TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            limit_micro_usd INTEGER NOT NULL CHECK (limit_micro_usd >= 0),
            committed_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (committed_micro_usd >= 0),
            reserved_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
            breaker_tripped INTEGER NOT NULL DEFAULT 0 CHECK (breaker_tripped IN (0, 1)),
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (scope_type, scope_id)
        )
    """),
    ("budget_reservations", """
        CREATE TABLE IF NOT EXISTS budget_reservations (
            reservation_id TEXT PRIMARY KEY,
            idempotency_key TEXT UNIQUE,
            state TEXT NOT NULL,
            reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
            actual_micro_usd INTEGER,
            released_micro_usd INTEGER NOT NULL DEFAULT 0,
            overrun INTEGER NOT NULL DEFAULT 0 CHECK (overrun IN (0, 1)),
            breaker_tripped INTEGER NOT NULL DEFAULT 0 CHECK (breaker_tripped IN (0, 1)),
            scopes_json TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            settled_at_ms INTEGER,
            audit_intent_sha256 TEXT,
            reconciliation_note TEXT
        )
    """),
    ("budget_nonces", """
        CREATE TABLE IF NOT EXISTS budget_nonces (
            nonce TEXT PRIMARY KEY,
            reservation_id TEXT,
            consumed_at_ms INTEGER NOT NULL
        )
    """),
    ("budget_audit_intents", """
        CREATE TABLE IF NOT EXISTS budget_audit_intents (
            intent_id TEXT PRIMARY KEY,
            reservation_id TEXT NOT NULL,
            intent_sha256 TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        )
    """),
    ("audit_chain_events", """
        CREATE TABLE IF NOT EXISTS audit_chain_events (
            seq_no INTEGER PRIMARY KEY,
            event_id TEXT UNIQUE NOT NULL,
            tenant_id TEXT NOT NULL,
            event_class TEXT NOT NULL,
            event_type TEXT NOT NULL,
            actor_principal TEXT NOT NULL,
            occurred_at_ms INTEGER NOT NULL,
            salted_payload_digest TEXT NOT NULL,
            tombstone_target_event_id TEXT,
            prev_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            export_state TEXT NOT NULL DEFAULT 'PENDING',
            export_attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at_ms INTEGER NOT NULL DEFAULT 0,
            claim_token TEXT,
            claim_expires_at_ms INTEGER NOT NULL DEFAULT 0,
            last_export_error TEXT
        )
    """),
    ("audit_erasable_payloads", """
        CREATE TABLE IF NOT EXISTS audit_erasable_payloads (
            event_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            salt_b64 TEXT NOT NULL,
            payload_blob TEXT NOT NULL,
            is_byok_encrypted INTEGER NOT NULL DEFAULT 0,
            erased_at_ms INTEGER
        )
    """),
    ("hitl_proposals", """
        CREATE TABLE IF NOT EXISTS hitl_proposals (
            proposal_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            requester_principal TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            action_sha256 TEXT NOT NULL,
            action_json TEXT NOT NULL,
            immutable_ref_uri TEXT,
            immutable_ref_sha256 TEXT,
            vault_policy TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at_ms BIGINT NOT NULL,
            expires_at_ms BIGINT NOT NULL,
            estimated_micro_usd BIGINT NOT NULL,
            scopes_json TEXT NOT NULL,
            executed_reservation_id TEXT,
            initiating_human TEXT,
            autonomous_owner_principal TEXT
        )
    """),
    ("killswitch_states", """
        CREATE TABLE IF NOT EXISTS killswitch_states (
            scope_key TEXT PRIMARY KEY,
            scope_type TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            active_killed INTEGER NOT NULL,
            generation INTEGER NOT NULL,
            reason TEXT NOT NULL,
            state_digest TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL
        )
    """),
    ("ks_high_water", """
        CREATE TABLE IF NOT EXISTS ks_high_water (
            scope_key TEXT PRIMARY KEY,
            generation INTEGER NOT NULL,
            active_killed INTEGER NOT NULL DEFAULT 0,
            issued_at_ms INTEGER NOT NULL DEFAULT 0,
            state_digest TEXT NOT NULL
        )
    """),
)


def _create_online_backup_0600(conn: sqlite3.Connection, bdir: Path, stem: str, tag: str) -> Tuple[Path, str]:
    bdir.mkdir(parents=True, exist_ok=True)
    ts_ns = time.time_ns()
    backup_file = bdir / f"{stem}.{tag}_{ts_ns}.db"
    _create_exclusive_0600_file(backup_file)
    try:
        b_conn = sqlite3.connect(str(backup_file), timeout=5.0, isolation_level=None)
        try:
            b_conn.execute("PRAGMA synchronous=FULL;")
            if sys.platform == "darwin":
                b_conn.execute("PRAGMA fullfsync=ON;")
            conn.backup(b_conn)
            # Convert finished backup to rollback-journal DELETE mode BEFORE hashing so
            # subsequent read-only `inspect_schema_version(backup)` never creates `-wal`/`-shm`.
            b_conn.execute("PRAGMA journal_mode=DELETE;")
            if not _check_integrity(b_conn):
                raise MigrationError("MIGRATION_BACKUP_FAILED", "Backup failed PRAGMA integrity_check")
        finally:
            b_conn.close()
        return backup_file, _file_sha256(backup_file)
    except BaseException:
        for suf in ("", "-wal", "-shm"):
            try:
                Path(str(backup_file) + suf).unlink()
            except OSError:
                pass
        raise


def upgrade_v1_to_v2(
    db_path: str | Path,
    *,
    backup_dir: Optional[str | Path] = None,
    single_coordinator: bool = False,
    vendor_backport_attested: bool = False,
) -> MigrationReceipt:
    """Upgrades a v1.1 (or empty) SQLite database cleanly to v2.0 with verified exclusive backup."""
    _check_wal_reset_safety(single_coordinator, vendor_backport_attested)
    raw_p = _reject_symlink_path(db_path, "db_path")
    if not raw_p.is_file():
        raise MigrationError("MIGRATION_DB_NOT_FOUND", f"Database file not found: {raw_p.name}")
    p = raw_p.resolve()

    if backup_dir is not None:
        raw_bdir = _reject_symlink_path(backup_dir, "backup_dir")
        bdir = raw_bdir.resolve()
    else:
        bdir = p.parent

    # Fast pre-check (re-validated inside write lock below)
    pre_info = inspect_schema_version(raw_p)
    if not pre_info["integrity_ok"]:
        raise MigrationError("MIGRATION_INTEGRITY_FAILED", "Pre-migration PRAGMA integrity_check failed")
    if pre_info["schema_version"] == "incompatible" or pre_info["schema_errors"] and pre_info["schema_version"] not in ("partial_v2",):
        raise MigrationError(
            "MIGRATION_UNSUPPORTED_VERSION",
            f"Incompatible schema ({pre_info['schema_version']}): {pre_info['schema_errors']}",
        )

    try:
        conn = sqlite3.connect(p.as_uri() + "?mode=rw", uri=True, timeout=5.0, isolation_level=None)
    except sqlite3.Error as exc:
        raise MigrationError("MIGRATION_SQLITE_ERROR", f"Failed to open DB for upgrade: {exc}") from exc

    backup_file: Optional[Path] = None
    try:
        try:
            jm_row = conn.execute("PRAGMA journal_mode=WAL;").fetchone()
        except sqlite3.OperationalError as exc:
            raise MigrationError("MIGRATION_DB_BUSY", f"Database busy enabling WAL: {exc}") from exc
        if not jm_row or str(jm_row[0]).lower() != "wal":
            raise MigrationError("SQLITE_WAL_UNSAFE", "Failed to enable WAL mode")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA secure_delete=ON;")
        if sys.platform == "darwin":
            conn.execute("PRAGMA fullfsync=ON;")

        # Acquire exclusive DB ownership (no competing writers/readers) WITHOUT holding an active TX
        # so conn.backup() runs cleanly with zero self-deadlock and zero concurrent mutation.
        try:
            conn.execute("PRAGMA locking_mode = EXCLUSIVE;")
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("COMMIT;")
        except sqlite3.OperationalError as exc:
            raise MigrationError("MIGRATION_DB_BUSY", f"Database busy; cannot acquire exclusive lock: {exc}") from exc

        pre_tables = set(_list_user_tables(conn))
        if _V2_META_TABLE in pre_tables:
            row = conn.execute(f"SELECT to_version FROM {_V2_META_TABLE} ORDER BY id DESC LIMIT 1").fetchone()
            meta_ver = str(row[0]) if row else ""
            if meta_ver == "v2.0":
                errs = _validate_v2_schema(conn, pre_tables)
                if errs:
                    raise MigrationError("MIGRATION_UNSUPPORTED_VERSION", f"Existing v2.0 schema invalid: {errs}")
                v1_counts = {
                    t: int(conn.execute(f"SELECT COUNT(*) FROM {_quote_ident(t)}").fetchone()[0])
                    for t in sorted(pre_tables)
                    if t not in V2_TABLES and t != _V2_META_TABLE
                }
                return MigrationReceipt(
                    db_path=str(p),
                    from_version="v2.0",
                    to_version="v2.0",
                    already_migrated=True,
                    backup_path=None,
                    backup_sha256=None,
                    tables_created=(),
                    v1_rows_preserved=v1_counts,
                    integrity_ok=True,
                )
            if meta_ver and meta_ver != "v2.0":
                raise MigrationError("MIGRATION_UNSUPPORTED_VERSION", f"Unsupported schema version: {meta_ver}")

        # Backup while EXCLUSIVE lock is held (outside TX -> zero deadlock, strictly pre-DDL!)
        backup_file, backup_sha = _create_online_backup_0600(conn, bdir, p.stem, "v1_backup")

        commit_attempted = False
        conn.execute("BEGIN IMMEDIATE;")
        try:
            pre_tables = set(_list_user_tables(conn))
            pre_v1_counts = {
                t: int(conn.execute(f"SELECT COUNT(*) FROM {_quote_ident(t)}").fetchone()[0])
                for t in sorted(pre_tables)
                if t not in V2_TABLES and t != _V2_META_TABLE
            }
            if not pre_tables:
                from_ver = "empty"
            elif any(t in pre_tables for t in V2_TABLES):
                from_ver = "partial_v2"
            else:
                from_ver = "v1.1"

            created: List[str] = []
            ts_ms = time.time_ns() // 1_000_000
            for tname, ddl in _V2_DDL:
                if tname not in pre_tables:
                    created.append(tname)
                conn.execute(ddl)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_chain_events_export "
                "ON audit_chain_events (export_state, next_attempt_at_ms, claim_expires_at_ms)"
            )
            post_tables = set(_list_user_tables(conn))
            schema_errs = _validate_v2_schema(conn, post_tables)
            if schema_errs:
                raise MigrationError("MIGRATION_UNSUPPORTED_VERSION", f"Post-DDL schema incompatible: {schema_errs}")
            conn.execute(
                f"INSERT INTO {_V2_META_TABLE} (from_version, to_version, applied_at_ms, backup_path, backup_sha256) "
                "VALUES (?, ?, ?, ?, ?)",
                (from_ver, "v2.0", ts_ms, backup_file.name, backup_sha),
            )
            # Verify integrity and v1.1 row preservation BEFORE COMMIT
            if not _check_integrity(conn):
                raise MigrationError("MIGRATION_INTEGRITY_FAILED", "Post-DDL PRAGMA integrity_check failed")
            for t, expected_n in pre_v1_counts.items():
                actual_n = int(conn.execute(f"SELECT COUNT(*) FROM {_quote_ident(t)}").fetchone()[0])
                if actual_n != expected_n:
                    raise MigrationError(
                        "MIGRATION_ROW_COUNT_MISMATCH",
                        f"v1.1 table {t!r} changed from {expected_n} to {actual_n} rows",
                    )
            commit_attempted = True
            conn.execute("COMMIT;")
            return MigrationReceipt(
                db_path=str(p),
                from_version=from_ver,
                to_version="v2.0",
                already_migrated=False,
                backup_path=str(backup_file),
                backup_sha256=backup_sha,
                tables_created=tuple(created),
                v1_rows_preserved=pre_v1_counts,
                integrity_ok=True,
            )
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            # Never unlink a verified backup once COMMIT has been attempted (outcome may be durable!)
            if not commit_attempted and backup_file is not None and backup_file.exists():
                try:
                    backup_file.unlink()
                except OSError:
                    pass
            raise
    except sqlite3.Error as exc:
        raise MigrationError("MIGRATION_SQLITE_ERROR", f"SQLite upgrade failed: {exc}") from exc
    finally:
        try:
            conn.execute("PRAGMA locking_mode = NORMAL;")
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1;").fetchone()
        except sqlite3.Error:
            pass
        conn.close()


def rollback_v2_to_v1(
    db_path: str | Path,
    *,
    backup_path: Optional[str | Path] = None,
    expected_backup_sha256: Optional[str] = None,
    force_restore_backup: bool = False,
    single_coordinator: bool = False,
    vendor_backport_attested: bool = False,
) -> RollbackReceipt:
    """
    Reverts a v2.0 database back to v1.1 safely:
    - Enforces WAL-reset safety before mutation.
    - Default mode (`force_restore_backup=False`): acquires `BEGIN IMMEDIATE` FIRST,
      refuses if ANY v2.0 table holds rows, drops empty v2.0 tables inside that TX.
    - Backup restore mode (`force_restore_backup=True`): rejects sidecar-bearing backups,
      copies backup into an isolated `0o600` temp file, hashes + integrity-checks that copy,
      captures a pre-restore safety backup, and restores through SQLite's Online Backup API
      into the locked live DB (never unlinking `-wal`/`-shm` under live connections).
    """
    if type(force_restore_backup) is not bool:
        raise MigrationError("MIGRATION_INVALID_ARG", "force_restore_backup must be a strict bool")
    if not force_restore_backup and (backup_path is not None or expected_backup_sha256 is not None):
        raise MigrationError("MIGRATION_INVALID_ARG", "backup_path and expected_backup_sha256 require force_restore_backup=True")
    _check_wal_reset_safety(single_coordinator, vendor_backport_attested)

    raw_p = _reject_symlink_path(db_path, "db_path")
    if not raw_p.is_file():
        raise MigrationError("MIGRATION_DB_NOT_FOUND", f"Database file not found: {raw_p.name}")
    p = raw_p.resolve()

    if force_restore_backup:
        if backup_path is None:
            raise MigrationError("MIGRATION_BACKUP_REQUIRED", "backup_path required when force_restore_backup=True")
        raw_bp = _reject_symlink_path(backup_path, "backup_path")
        if not raw_bp.is_file():
            raise MigrationError("MIGRATION_BACKUP_NOT_FOUND", f"Backup file not found: {raw_bp.name}")
        bp = raw_bp.resolve()
        if bp == p:
            raise MigrationError("MIGRATION_UNSAFE_PATH", "backup_path must differ from db_path")
        # Reject ambiguous backups carrying uncheckpointed WAL/SHM sidecars
        for suf in ("-wal", "-shm"):
            if Path(str(bp) + suf).exists():
                raise MigrationError("MIGRATION_BACKUP_SIDECAR_UNSAFE", f"Backup carries sidecar file {bp.name}{suf}")

        # Stage into an isolated private 0o700 directory so no sibling process can swap or add sidecars
        stage_dir = Path(tempfile.mkdtemp(prefix="zs_rb_stage_"))
        if os.name == "posix":
            os.chmod(str(stage_dir), 0o700)
        staged = stage_dir / "backup.db"
        try:
            fd = os.open(str(staged), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                with bp.open("rb") as src_f, os.fdopen(fd, "wb") as dst_f:
                    for chunk in iter(lambda: src_f.read(65536), b""):
                        dst_f.write(chunk)
                    dst_f.flush()
                    os.fsync(dst_f.fileno())
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise

            actual_sha = _file_sha256(staged)
            exp_sha = expected_backup_sha256
            if exp_sha is None:
                try:
                    rc = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True, timeout=5.0)
                    try:
                        tables = set(_list_user_tables(rc))
                        if _V2_META_TABLE in tables:
                            row = rc.execute(
                                f"SELECT backup_sha256 FROM {_V2_META_TABLE} ORDER BY id DESC LIMIT 1"
                            ).fetchone()
                            if row and row[0]:
                                exp_sha = str(row[0])
                    finally:
                        rc.close()
                except sqlite3.Error:
                    pass
            if not exp_sha or actual_sha != exp_sha:
                raise MigrationError("MIGRATION_BACKUP_SHA_MISMATCH", "Backup SHA-256 does not match expected digest")

            # Use ONE single immutable read-only SQLite connection for BOTH integrity_check AND backup()!
            try:
                src_conn = sqlite3.connect(staged.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=5.0)
            except sqlite3.Error as exc:
                raise MigrationError("MIGRATION_BACKUP_CORRUPT", f"Staged backup is corrupt/unreadable: {exc}") from exc
            dst_conn: Optional[sqlite3.Connection] = None
            try:
                try:
                    if not _check_integrity(src_conn):
                        raise MigrationError("MIGRATION_BACKUP_CORRUPT", "Staged backup failed PRAGMA integrity_check")
                except sqlite3.Error as exc:
                    raise MigrationError("MIGRATION_BACKUP_CORRUPT", f"Staged backup is corrupt/unreadable: {exc}") from exc

                dst_conn = sqlite3.connect(p.as_uri() + "?mode=rw", uri=True, timeout=5.0, isolation_level=None)
                dst_conn.execute("PRAGMA synchronous=FULL;")
                if sys.platform == "darwin":
                    dst_conn.execute("PRAGMA fullfsync=ON;")
                try:
                    dst_conn.execute("PRAGMA locking_mode = EXCLUSIVE;")
                    dst_conn.execute("BEGIN IMMEDIATE;")
                    dst_conn.execute("COMMIT;")
                except sqlite3.OperationalError as exc:
                    raise MigrationError("MIGRATION_DB_BUSY", f"Database busy; cannot acquire exclusive lock: {exc}") from exc
                pre_v2 = {t for t in _list_user_tables(dst_conn) if t in V2_TABLES or t == _V2_META_TABLE}
                safety_path, _safety_sha = _create_online_backup_0600(dst_conn, p.parent, p.stem, "pre_rollback")
                src_conn.backup(dst_conn)
                if not _check_integrity(dst_conn):
                    raise MigrationError("MIGRATION_INTEGRITY_FAILED", "Post-restore PRAGMA integrity_check failed")
                post_v2 = {t for t in _list_user_tables(dst_conn) if t in V2_TABLES or t == _V2_META_TABLE}
                removed = tuple(sorted(pre_v2 - post_v2))
                return RollbackReceipt(
                    db_path=str(p),
                    mode="restore_backup",
                    restored_from=bp.name,
                    safety_backup_path=str(safety_path),
                    tables_removed=removed,
                    integrity_ok=True,
                )
            except sqlite3.Error as exc:
                raise MigrationError("MIGRATION_SQLITE_ERROR", f"SQLite restore failed: {exc}") from exc
            finally:
                if dst_conn is not None:
                    try:
                        dst_conn.execute("PRAGMA locking_mode = NORMAL;")
                        dst_conn.execute("SELECT 1 FROM sqlite_master LIMIT 1;").fetchone()
                    except sqlite3.Error:
                        pass
                    dst_conn.close()
                src_conn.close()
        finally:
            import shutil as _shutil
            _shutil.rmtree(stage_dir, ignore_errors=True)

    # Safe drop-empty-v2 mode: acquire BEGIN IMMEDIATE FIRST, validate exact metadata schema, then drop!
    try:
        conn = sqlite3.connect(p.as_uri() + "?mode=rw", uri=True, timeout=5.0, isolation_level=None)
    except sqlite3.Error as exc:
        raise MigrationError("MIGRATION_SQLITE_ERROR", f"Failed to open DB for rollback: {exc}") from exc
    try:
        conn.execute("PRAGMA synchronous=FULL;")
        if sys.platform == "darwin":
            conn.execute("PRAGMA fullfsync=ON;")
        try:
            conn.execute("BEGIN IMMEDIATE;")
        except sqlite3.OperationalError as exc:
            raise MigrationError("MIGRATION_DB_BUSY", f"Database busy; cannot acquire write lock: {exc}") from exc
        try:
            tables = set(_list_user_tables(conn))
            # Validate EXACT metadata table columns & NULL-safe to_version check (never drop unknown tables!)
            if _V2_META_TABLE in tables:
                meta_cols = _table_columns(conn, _V2_META_TABLE)
                expected_meta_cols = {"id", "from_version", "to_version", "applied_at_ms", "backup_path", "backup_sha256"}
                if meta_cols != expected_meta_cols:
                    raise MigrationError("MIGRATION_UNSUPPORTED_VERSION", f"Unrecognized zs_schema_migrations columns: {sorted(meta_cols)}")
                bad_rows = conn.execute(
                    f"SELECT COUNT(*) FROM {_V2_META_TABLE} WHERE to_version IS NULL OR to_version != 'v2.0'"
                ).fetchone()[0]
                if int(bad_rows) > 0:
                    raise MigrationError("MIGRATION_UNSUPPORTED_VERSION", f"Refusing rollback: {bad_rows} unrecognized migration metadata row(s)")
            non_empty = []
            for t in V2_TABLES:
                if t in tables:
                    n = int(conn.execute(f"SELECT COUNT(*) FROM {_quote_ident(t)}").fetchone()[0])
                    if n > 0:
                        non_empty.append(f"{t}={n}")
            if non_empty:
                raise MigrationError(
                    "MIGRATION_DATA_LOSS_REFUSED",
                    f"Refusing rollback while v2.0 tables contain data: {', '.join(non_empty)}",
                )
            removed_list: List[str] = []
            for t in (*V2_TABLES, _V2_META_TABLE):
                if t in tables:
                    conn.execute(f"DROP TABLE {_quote_ident(t)}")
                    removed_list.append(t)
            if not _check_integrity(conn):
                raise MigrationError("MIGRATION_INTEGRITY_FAILED", "Post-rollback PRAGMA integrity_check failed")
            conn.execute("COMMIT;")
            return RollbackReceipt(
                db_path=str(p),
                mode="drop_empty_v2",
                restored_from=None,
                safety_backup_path=None,
                tables_removed=tuple(removed_list),
                integrity_ok=True,
            )
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
    except sqlite3.Error as exc:
        raise MigrationError("MIGRATION_SQLITE_ERROR", f"SQLite rollback failed: {exc}") from exc
    finally:
        conn.close()


__all__ = [
    "V2_TABLES",
    "MigrationError",
    "MigrationReceipt",
    "RollbackReceipt",
    "inspect_schema_version",
    "upgrade_v1_to_v2",
    "rollback_v2_to_v1",
]
