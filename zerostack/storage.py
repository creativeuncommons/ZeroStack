"""
ZeroStack Pluggable Storage Protocols, Profiles & Enterprise Adapters
====================================================================
Provides a clean abstraction over storage engines while preserving 100% Python
standard library purity in ZeroStack core:
1. Re-exports `JournalStore`, `TelemetryStore`, and `GatewayTelemetryStore` Protocols.
2. `SQLiteHardenedProfile`: Turnkey configuration presets (`single_node()`, `multi_process()`).
3. `PostgresJournalAdapter`: Dependency-free PEP-249 DB-API 2.0 adapter for ZeroLoop
   (works with psycopg3, psycopg2, or any DB-API 2.0 connection pool via `conn_factory`).
4. `PostgresTelemetryAdapter`: Dependency-free PEP-249 batched adapter for AgentTrace.

Zero external dependencies: 100% Python standard library.
"""

import re
import sys
import json
import time
import uuid
import queue
import hashlib
import threading
import contextlib
import datetime
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroloop, agenttrace, hypergate

JournalStore = zeroloop.JournalStore
TelemetryStore = agenttrace.TelemetryStore
GatewayTelemetryStore = hypergate.GatewayTelemetryStore

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_GENESIS_HASH = getattr(zeroloop, "GENESIS_HASH", "0" * 64)


def _validate_ident(name: str, label: str = "identifier") -> str:
    if not _SAFE_IDENT_RE.fullmatch(name):
        raise ValueError(f"Unsafe SQL {label}: {name!r}")
    return name


def _canonical_json(obj: Any) -> str:
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    except Exception:
        return json.dumps(str(obj), sort_keys=True, separators=(",", ":"))


@dataclass
class SQLiteHardenedProfile:
    """Presets tuning ZeroStack's built-in hardened SQLite WAL engines."""
    name: str = "single_node"
    async_batching: bool = True
    shard_by_pid: bool = False
    sharded_loop_subdirs: bool = False
    batch_size: int = 128
    flush_interval_ms: float = 25.0

    @classmethod
    def single_node(cls) -> "SQLiteHardenedProfile":
        """Optimal for a single multi-threaded worker process with high write throughput."""
        return cls(
            name="single_node",
            async_batching=True,
            shard_by_pid=False,
            sharded_loop_subdirs=False,
        )

    @classmethod
    def multi_process(cls) -> "SQLiteHardenedProfile":
        """Eliminates cross-process SQLite writer lock contention across Uvicorn/Gunicorn workers."""
        return cls(
            name="multi_process",
            async_batching=True,
            shard_by_pid=True,
            sharded_loop_subdirs=True,
        )


class PostgresJournalAdapter:
    """
    Dependency-free PEP-249 DB-API 2.0 PostgreSQL adapter implementing `JournalStore`.
    Inject via `EnterpriseConfig(journal_factory=lambda sid: PostgresJournalAdapter(pool.getconn, sid))`.
    """
    def __init__(
        self,
        conn_factory: Callable[[], Any],
        loop_id: str,
        paramstyle: str = "%s",
        table_prefix: str = "zeroloop_",
    ):
        self.conn_factory = conn_factory
        self.loop_id = loop_id
        self.paramstyle = paramstyle
        self.table_prefix = _validate_ident(table_prefix, "table_prefix")
        self.db_path = f"postgres://{self.table_prefix}{self.loop_id}"
        self._lock = threading.RLock()
        self._conn: Optional[Any] = None
        self._tx_depth: int = 0
        self._init_schema()

    def _get_conn(self):
        if self._conn is None or getattr(self._conn, "closed", False):
            self._conn = self.conn_factory()
        return self._conn

    def _reset_conn(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    @contextlib.contextmanager
    def atomic(self):
        """Re-entrant DB-API 2.0 transaction scope with disconnect reset."""
        with self._lock:
            conn = self._get_conn()
            is_outer = self._tx_depth == 0
            self._tx_depth += 1
            try:
                yield conn
            except Exception:
                self._tx_depth -= 1
                if is_outer:
                    try:
                        conn.rollback()
                    except Exception:
                        self._reset_conn()
                raise
            else:
                self._tx_depth -= 1
                if is_outer:
                    try:
                        conn.commit()
                    except Exception:
                        self._reset_conn()
                        raise

    def _init_schema(self):
        p = self.table_prefix
        ddl = [
            f"""
            CREATE TABLE IF NOT EXISTS {p}meta (
                loop_id TEXT NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (loop_id, key)
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS {p}events (
                loop_id TEXT NOT NULL,
                event_id BIGINT NOT NULL,
                event_uuid TEXT NOT NULL UNIQUE,
                timestamp_ns BIGINT NOT NULL,
                timestamp_iso TEXT NOT NULL,
                event_type TEXT NOT NULL,
                step_idx INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                prev_event_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                PRIMARY KEY (loop_id, event_id)
            );
            """,
            f"CREATE INDEX IF NOT EXISTS idx_{p}events_step ON {p}events (loop_id, step_idx);",
            f"""
            CREATE TABLE IF NOT EXISTS {p}idempotency_index (
                loop_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                step_idx INTEGER NOT NULL,
                input_hash TEXT NOT NULL,
                output_json TEXT NOT NULL,
                executed_at_iso TEXT NOT NULL,
                PRIMARY KEY (loop_id, idempotency_key)
            );
            """,
            f"""
            CREATE TABLE IF NOT EXISTS {p}step_checkpoints (
                loop_id TEXT NOT NULL,
                step_idx INTEGER NOT NULL,
                context_json TEXT NOT NULL,
                step_name TEXT,
                timestamp_iso TEXT NOT NULL,
                PRIMARY KEY (loop_id, step_idx)
            );
            """,
        ]
        with self.atomic() as conn:
            cur = conn.cursor()
            for stmt in ddl:
                cur.execute(stmt)
            cur.close()

    def set_meta(self, key: str, value: Any):
        p = self.table_prefix
        ph = self.paramstyle
        val_str = json.dumps(value) if not isinstance(value, str) else value
        with self.atomic() as conn:
            cur = conn.cursor()
            cur.execute(
                f"INSERT INTO {p}meta (loop_id, key, value) VALUES ({ph}, {ph}, {ph}) "
                f"ON CONFLICT (loop_id, key) DO UPDATE SET value = excluded.value;",
                (self.loop_id, key, val_str),
            )
            cur.close()

    def get_meta(self, key: str, default: Any = None) -> Any:
        p = self.table_prefix
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(f"SELECT value FROM {p}meta WHERE loop_id = {ph} AND key = {ph};", (self.loop_id, key))
            row = cur.fetchone()
            cur.close()
        if not row:
            return default
        raw = row[0] if not isinstance(row, dict) else row["value"]
        try:
            return json.loads(raw)
        except Exception:
            return raw

    def get_latest_event_hash(self) -> Tuple[int, str]:
        p = self.table_prefix
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"SELECT event_id, event_hash FROM {p}events WHERE loop_id = {ph} ORDER BY event_id DESC LIMIT 1;",
                (self.loop_id,),
            )
            row = cur.fetchone()
            cur.close()
        if not row:
            return 0, _GENESIS_HASH
        return (row[0], row[1]) if not isinstance(row, dict) else (row["event_id"], row["event_hash"])

    def record_event(self, event_type: Union[str, Any], payload: Dict[str, Any], step_idx: int = 0):
        p = self.table_prefix
        ph = self.paramstyle
        ev_type = event_type.value if hasattr(event_type, "value") else str(event_type)
        ev_uuid = f"ev_{uuid.uuid4().hex}"
        now_ns = time.time_ns()
        now_iso = datetime.datetime.fromtimestamp(now_ns / 1_000_000_000.0, datetime.timezone.utc).isoformat()
        payload_str = _canonical_json(payload)

        with self.atomic() as conn:
            cur = conn.cursor()
            cur.execute(
                f"SELECT event_id, event_hash FROM {p}events WHERE loop_id = {ph} ORDER BY event_id DESC LIMIT 1 FOR UPDATE;",
                (self.loop_id,),
            )
            last_row = cur.fetchone()
            if last_row:
                prev_id = last_row[0] if not isinstance(last_row, dict) else last_row["event_id"]
                prev_hash = last_row[1] if not isinstance(last_row, dict) else last_row["event_hash"]
                next_id = int(prev_id) + 1
            else:
                prev_hash = _GENESIS_HASH
                next_id = 1

            hash_input = f"{prev_hash}:{next_id}:{ev_type}:{step_idx}:{payload_str}:{now_ns}".encode("utf-8")
            event_hash = hashlib.sha256(hash_input).hexdigest()

            cur.execute(
                f"""
                INSERT INTO {p}events (
                    loop_id, event_id, event_uuid, timestamp_ns, timestamp_iso,
                    event_type, step_idx, payload_json, prev_event_hash, event_hash
                ) VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph});
                """,
                (self.loop_id, next_id, ev_uuid, now_ns, now_iso, ev_type, step_idx, payload_str, prev_hash, event_hash),
            )
            cur.close()

        return zeroloop.LoopEvent(
            event_id=next_id,
            event_uuid=ev_uuid,
            timestamp_ns=now_ns,
            timestamp_iso=now_iso,
            event_type=ev_type,
            step_idx=step_idx,
            payload=payload,
            prev_event_hash=prev_hash,
            event_hash=event_hash,
        )

    def get_idempotent_result(self, idempotency_key: str, default: Any = None) -> Any:
        p = self.table_prefix
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"SELECT output_json FROM {p}idempotency_index WHERE loop_id = {ph} AND idempotency_key = {ph};",
                (self.loop_id, idempotency_key),
            )
            row = cur.fetchone()
            cur.close()
        if not row:
            return default
        raw = row[0] if not isinstance(row, dict) else row["output_json"]
        try:
            return json.loads(raw)
        except Exception:
            return raw

    def store_idempotent_result(self, idempotency_key: str, tool_name: str, step_idx: int, inputs: Any, output: Any):
        p = self.table_prefix
        ph = self.paramstyle
        input_hash = hashlib.sha256(_canonical_json(inputs).encode("utf-8")).hexdigest()
        output_str = _canonical_json(output)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.atomic() as conn:
            cur = conn.cursor()
            cur.execute(
                f"""
                INSERT INTO {p}idempotency_index (
                    loop_id, idempotency_key, tool_name, step_idx, input_hash, output_json, executed_at_iso
                ) VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})
                ON CONFLICT (loop_id, idempotency_key) DO UPDATE SET output_json = excluded.output_json;
                """,
                (self.loop_id, idempotency_key, tool_name, step_idx, input_hash, output_str, now_iso),
            )
            cur.close()

    def save_checkpoint(self, step_idx: int, context: Dict[str, Any], step_name: str = ""):
        p = self.table_prefix
        ph = self.paramstyle
        ctx_str = _canonical_json(context)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.atomic() as conn:
            cur = conn.cursor()
            cur.execute(
                f"""
                INSERT INTO {p}step_checkpoints (loop_id, step_idx, context_json, step_name, timestamp_iso)
                VALUES ({ph}, {ph}, {ph}, {ph}, {ph})
                ON CONFLICT (loop_id, step_idx) DO UPDATE SET
                    context_json = excluded.context_json,
                    timestamp_iso = excluded.timestamp_iso;
                """,
                (self.loop_id, step_idx, ctx_str, step_name, now_iso),
            )
            cur.execute(
                f"""
                DELETE FROM {p}step_checkpoints
                WHERE loop_id = {ph} AND step_idx NOT IN (
                    SELECT step_idx FROM {p}step_checkpoints
                    WHERE loop_id = {ph} ORDER BY step_idx DESC LIMIT 50
                );
                """,
                (self.loop_id, self.loop_id),
            )
            cur.close()

    def get_latest_checkpoint(self) -> Optional[Tuple[int, Dict[str, Any], str]]:
        p = self.table_prefix
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"SELECT step_idx, context_json, step_name FROM {p}step_checkpoints WHERE loop_id = {ph} ORDER BY step_idx DESC LIMIT 1;",
                (self.loop_id,),
            )
            row = cur.fetchone()
            cur.close()
        if not row:
            return None
        s_idx, ctx_raw, s_name = (
            (row[0], row[1], row[2])
            if not isinstance(row, dict)
            else (row["step_idx"], row["context_json"], row["step_name"])
        )
        try:
            ctx = json.loads(ctx_raw)
        except Exception:
            ctx = {}
        return int(s_idx), ctx, s_name or ""

    def get_events(self, limit: int = 1000) -> List[Any]:
        p = self.table_prefix
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"""
                SELECT event_id, event_uuid, timestamp_ns, timestamp_iso, event_type,
                       step_idx, payload_json, prev_event_hash, event_hash
                FROM {p}events WHERE loop_id = {ph} ORDER BY event_id ASC LIMIT {ph};
                """,
                (self.loop_id, limit),
            )
            rows = cur.fetchall()
            cur.close()
        events = []
        for r in rows:
            ev_id, ev_uuid, ts_ns, ts_iso, ev_type, st_idx, pl_json, prev_h, ev_h = r
            try:
                payload = json.loads(pl_json)
            except Exception:
                payload = {"raw": pl_json}
            events.append(
                zeroloop.LoopEvent(
                    event_id=int(ev_id),
                    event_uuid=ev_uuid,
                    timestamp_ns=int(ts_ns),
                    timestamp_iso=ts_iso,
                    event_type=ev_type,
                    step_idx=int(st_idx),
                    payload=payload,
                    prev_event_hash=prev_h,
                    event_hash=ev_h,
                )
            )
        return events

    def verify_chain(self) -> Tuple[bool, int, str]:
        p = self.table_prefix
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"SELECT event_id, timestamp_ns, event_type, step_idx, payload_json, prev_event_hash, event_hash "
                f"FROM {p}events WHERE loop_id = {ph} ORDER BY event_id ASC;",
                (self.loop_id,),
            )
            rows = cur.fetchall()
            cur.close()

        count = 0
        expected_prev = _GENESIS_HASH
        for r in rows:
            ev_id, ts_ns, ev_type, st_idx, pl_json, prev_h, ev_h = r
            count += 1
            if prev_h != expected_prev:
                return False, int(ev_id), f"Broken link at event {ev_id}: expected {expected_prev}, got {prev_h}"
            hash_input = f"{expected_prev}:{ev_id}:{ev_type}:{st_idx}:{pl_json}:{ts_ns}".encode("utf-8")
            calc_hash = hashlib.sha256(hash_input).hexdigest()
            if calc_hash != ev_h:
                return False, int(ev_id), f"Tampered payload at event {ev_id}"
            expected_prev = ev_h

        if count == 0:
            return True, 0, "EMPTY_JOURNAL"
        return True, count, "VERIFIED"

    def close(self):
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.commit()
                    self._conn.close()
                except Exception:
                    pass
                finally:
                    self._conn = None


class PostgresTelemetryAdapter:
    """
    Dependency-free PEP-249 DB-API 2.0 PostgreSQL adapter implementing `TelemetryStore`.
    Supports async micro-batching via `executemany` over any DB-API 2.0 connection factory.
    """
    def __init__(
        self,
        conn_factory: Callable[[], Any],
        paramstyle: str = "%s",
        table_name: str = "agenttrace_spans",
        batch_size: int = 128,
        flush_interval_ms: float = 25.0,
        async_batching: bool = True,
    ):
        self.conn_factory = conn_factory
        self.paramstyle = paramstyle
        self.table_name = _validate_ident(table_name, "table_name")
        self.batch_size = max(1, int(batch_size))
        self.flush_interval_ms = max(1.0, float(flush_interval_ms))
        self.async_batching = bool(async_batching)
        self._lock = threading.Lock()
        self._conn: Optional[Any] = None
        self._closed = False
        self.failed_batches: int = 0
        self.dropped_spans: int = 0
        self._init_schema()

        self._write_queue: queue.Queue = queue.Queue(maxsize=10000)
        self._writer_thread: Optional[threading.Thread] = None
        if self.async_batching:
            self._writer_thread = threading.Thread(
                target=self._writer_loop,
                name="zerostack-pg-telemetry-writer",
                daemon=True,
            )
            self._writer_thread.start()

    def _get_conn(self):
        if self._conn is None:
            self._conn = self.conn_factory()
        return self._conn

    def _init_schema(self):
        t = self.table_name
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {t} (
                    span_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    parent_span_id TEXT,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    start_time_ns BIGINT NOT NULL,
                    end_time_ns BIGINT,
                    duration_ms DOUBLE PRECISION,
                    status TEXT NOT NULL,
                    status_message TEXT,
                    attributes_json TEXT,
                    events_json TEXT
                );
                """
            )
            cur.execute(f"CREATE INDEX IF NOT EXISTS idx_{t}_trace ON {t} (trace_id);")
            conn.commit()
            cur.close()

    def _commit_batch(self, span_dicts: List[Dict[str, Any]]):
        if not span_dicts:
            return
        t = self.table_name
        ph = self.paramstyle
        rows = [
            (
                sd["span_id"],
                sd["trace_id"],
                sd.get("parent_span_id"),
                sd["name"],
                sd["kind"],
                sd["start_time_ns"],
                sd.get("end_time_ns"),
                sd.get("duration_ms"),
                sd["status"],
                sd.get("status_message"),
                json.dumps(sd.get("attributes", {}), default=str),
                json.dumps(sd.get("events", []), default=str),
            )
            for sd in span_dicts
        ]
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            try:
                cur.executemany(
                    f"""
                    INSERT INTO {t} (
                        span_id, trace_id, parent_span_id, name, kind,
                        start_time_ns, end_time_ns, duration_ms, status,
                        status_message, attributes_json, events_json
                    ) VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})
                    ON CONFLICT (span_id) DO UPDATE SET
                        end_time_ns = excluded.end_time_ns,
                        duration_ms = excluded.duration_ms,
                        status = excluded.status,
                        status_message = excluded.status_message,
                        attributes_json = excluded.attributes_json,
                        events_json = excluded.events_json;
                    """,
                    rows,
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                cur.close()

    def _writer_loop(self):
        interval_s = self.flush_interval_ms / 1000.0
        stopping = False
        while not stopping:
            span_dicts: List[Dict[str, Any]] = []
            flush_events: List[threading.Event] = []
            stop_events: List[threading.Event] = []
            try:
                first = self._write_queue.get(timeout=interval_s)
            except queue.Empty:
                continue

            items = [first]
            while len(items) < self.batch_size:
                try:
                    items.append(self._write_queue.get_nowait())
                except queue.Empty:
                    break

            for kind, payload in items:
                if kind == "SPAN":
                    span_dicts.append(payload)
                elif kind == "FLUSH":
                    flush_events.append(payload)
                elif kind == "STOP":
                    stopping = True
                    stop_events.append(payload)

            if span_dicts:
                try:
                    self._commit_batch(span_dicts)
                except Exception:
                    self.failed_batches += 1
                    try:
                        if self._conn is not None:
                            self._conn.close()
                    except Exception:
                        pass
                    self._conn = None
            for ev in flush_events:
                ev.set()

            if stopping:
                while True:
                    rem_spans: List[Dict[str, Any]] = []
                    rem_flushes: List[threading.Event] = []
                    for _ in range(self.batch_size):
                        try:
                            k, p = self._write_queue.get_nowait()
                        except queue.Empty:
                            break
                        if k == "SPAN":
                            rem_spans.append(p)
                        elif k == "FLUSH":
                            rem_flushes.append(p)
                        elif k == "STOP":
                            stop_events.append(p)
                    if not rem_spans and not rem_flushes:
                        break
                    if rem_spans:
                        try:
                            self._commit_batch(rem_spans)
                        except Exception:
                            self.failed_batches += 1
                    for ev in rem_flushes:
                        ev.set()
                for ev in stop_events:
                    ev.set()

    def record_span(self, span: Any):
        if self._closed:
            return
        sd = span.to_dict() if hasattr(span, "to_dict") else dict(span)
        if not self.async_batching:
            self._commit_batch([sd])
            return
        try:
            self._write_queue.put_nowait(("SPAN", sd))
        except queue.Full:
            # Drop-oldest non-blocking backpressure so foreground threads never deadlock
            try:
                self._write_queue.get_nowait()
            except queue.Empty:
                pass
            self.dropped_spans += 1
            try:
                self._write_queue.put_nowait(("SPAN", sd))
            except queue.Full:
                self.dropped_spans += 1

    def flush(self, timeout: float = 5.0) -> bool:
        if not self.async_batching or self._closed:
            return True
        if self._writer_thread is None or not self._writer_thread.is_alive():
            return True
        evt = threading.Event()
        self._write_queue.put(("FLUSH", evt), timeout=timeout)
        return evt.wait(timeout=timeout)

    def get_trace_spans(self, trace_id: str) -> List[Dict[str, Any]]:
        self.flush(timeout=5.0)
        t = self.table_name
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"SELECT span_id, trace_id, parent_span_id, name, kind, start_time_ns, end_time_ns, "
                f"duration_ms, status, status_message, attributes_json, events_json "
                f"FROM {t} WHERE trace_id = {ph} ORDER BY start_time_ns ASC;",
                (trace_id,),
            )
            rows = cur.fetchall()
            cur.close()
        out = []
        for r in rows:
            out.append({
                "span_id": r[0],
                "trace_id": r[1],
                "parent_span_id": r[2],
                "name": r[3],
                "kind": r[4],
                "start_time_ns": r[5],
                "end_time_ns": r[6],
                "duration_ms": r[7],
                "status": r[8],
                "status_message": r[9],
                "attributes": json.loads(r[10] or "{}"),
                "events": json.loads(r[11] or "[]"),
            })
        return out

    def list_traces(self, limit: int = 50) -> List[Dict[str, Any]]:
        self.flush(timeout=5.0)
        t = self.table_name
        ph = self.paramstyle
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                f"""
                SELECT
                    trace_id,
                    COUNT(*) as total_spans,
                    MIN(start_time_ns) as start_time_ns,
                    MAX(end_time_ns) as end_time_ns,
                    SUM(CASE WHEN status = 'ERROR' THEN 1 ELSE 0 END) as error_count
                FROM {t}
                GROUP BY trace_id
                ORDER BY start_time_ns DESC
                LIMIT {ph};
                """,
                (limit,),
            )
            rows = cur.fetchall()
            cur.close()
        return [
            {
                "trace_id": r[0],
                "total_spans": int(r[1] or 0),
                "start_time_ns": r[2],
                "end_time_ns": r[3],
                "total_duration_ms": round(((r[3] - r[2]) / 1_000_000.0), 2) if (r[2] and r[3]) else 0.0,
                "error_count": int(r[4] or 0),
            }
            for r in rows
        ]

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._writer_thread is not None and self._writer_thread.is_alive():
            evt = threading.Event()
            try:
                self._write_queue.put(("STOP", evt), timeout=2.0)
                evt.wait(timeout=3.0)
            except Exception:
                pass
            self._writer_thread.join(timeout=3.0)
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                finally:
                    self._conn = None


__all__ = [
    "JournalStore",
    "TelemetryStore",
    "GatewayTelemetryStore",
    "SQLiteHardenedProfile",
    "PostgresJournalAdapter",
    "PostgresTelemetryAdapter",
]
