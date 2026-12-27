#!/usr/bin/env python3
"""
ZeroStack v2.0 — Durable HITL Approval Store & Dry-Run Burn-In Tracker
======================================================================
Pure Python standard library implementation for Gate G3:
- `VolatileVaultPolicy`: `REACQUIRE_IMMUTABLE_REF`, `BYOK_ENCRYPTED`, `EXPIRE_FAIL_CLOSED`.
- `HITLApprovalStore`: Shares the **SAME authoritative database** as `BudgetLedgerV2`:
  * Reuses `_normalize_scopes_arg`, `_validate_nonneg_i64`, `_reserve_in_tx`,
    and `_release_in_tx` (zero empty-scope bypass, zero int() coercion).
  * `create_proposal()` validates all inputs FIRST, then releases any matching
    pre-approval reservation and inserts the pending proposal in ONE transaction.
  * `authorize_and_dispatch()` samples `now_ms` INSIDE the transaction, authenticates
    the approval envelope FIRST (§7.3 precedence), enforces `tenant_id` &
    `requester_principal` binding against the stored proposal, checks live action
    digest, re-reserves budget across ALL scopes, consumes single-use nonce,
    marks DISPATCHED + audit intent, and marks proposal EXECUTED atomically.
- `DryRunBurnInTracker`: Thread-safe (`RLock`) with automatic `COUNTERFACTUAL`
  tagging after any synthetic dry-run interception. Never auto-enables live writes.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import hypergate, zeromcp  # noqa: F401
from budget_v2 import (
    INT64_MAX,
    BudgetError,
    BudgetLedgerV2,
    BudgetReservation,
    _normalize_scopes_arg,
    _validate_nonneg_i64,
)
from zeromcp_identity import PrincipalType, canonicalize_existing_principal


def _principal_tenant(canon_principal: str) -> str:
    return canon_principal.split(":", 2)[1]
from zeromcp_jcs import jcs_dumps
from zerostack.byok import ApprovalEvalResult, ApprovalKeySpec, compute_action_sha256, evaluate_approval, verify_approval_envelope


class VolatileVaultPolicy(str, Enum):
    REACQUIRE_IMMUTABLE_REF = "REACQUIRE_IMMUTABLE_REF"
    BYOK_ENCRYPTED = "BYOK_ENCRYPTED"
    EXPIRE_FAIL_CLOSED = "EXPIRE_FAIL_CLOSED"


class ProposalStatus(str, Enum):
    PENDING = "PENDING"
    EXECUTED = "EXECUTED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


@dataclass(frozen=True)
class HITLProposal:
    proposal_id: str
    tenant_id: str
    requester_principal: str
    tool_name: str
    tool_version: str
    action_sha256: str
    immutable_ref_uri: Optional[str]
    immutable_ref_sha256: Optional[str]
    vault_policy: VolatileVaultPolicy
    status: ProposalStatus
    created_at_ms: int
    expires_at_ms: int
    estimated_micro_usd: int
    scopes: Tuple[Tuple[str, str], ...]
    executed_reservation_id: Optional[str] = None


@dataclass(frozen=True)
class HITLDispatchResult:
    allowed: bool
    decision: str  # "ALLOW_DISPATCH" | "DENY"
    error_code: Optional[str] = None
    reason: str = ""
    reservation: Optional[BudgetReservation] = None
    sod_override: bool = False


class _TxAbort(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


class HITLApprovalStore:
    """Durable HITL proposal & atomic execution gate sharing BudgetLedgerV2's DB."""

    def __init__(
        self,
        budget_ledger: BudgetLedgerV2,
        *,
        clock_ms: Optional[Callable[[], int]] = None,
    ):
        self.ledger = budget_ledger
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._init_schema()

    def _init_schema(self) -> None:
        with self.ledger.atomic_tx() as tx:
            tx.execute_raw(
                """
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
                    executed_reservation_id TEXT
                )
                """
            )

    def create_proposal(
        self,
        *,
        tenant_id: str,
        requester_principal: str,
        tool_name: str,
        tool_version: str,
        action_payload: Mapping[str, Any],
        scopes: Mapping[str, str],
        estimated_micro_usd: int,
        ttl_ms: int = 86_400_000,
        vault_policy: VolatileVaultPolicy = VolatileVaultPolicy.EXPIRE_FAIL_CLOSED,
        immutable_ref_uri: Optional[str] = None,
        immutable_ref_sha256: Optional[str] = None,
        pre_approval_reservation_id: Optional[str] = None,
    ) -> HITLProposal:
        # 1. Strictly validate ALL inputs BEFORE touching any reservation or DB row
        canon_req = canonicalize_existing_principal(requester_principal)
        req_tenant = _principal_tenant(canon_req)
        norm_tenant = tenant_id.strip().lower()
        if not norm_tenant or req_tenant != norm_tenant:
            raise ValueError("requester_principal tenant does not match proposal tenant_id")
        est = _validate_nonneg_i64(estimated_micro_usd, "estimated_micro_usd")
        eff_ttl = _validate_nonneg_i64(ttl_ms, "ttl_ms")
        if eff_ttl <= 0:
            raise ValueError("ttl_ms must be > 0")
        scope_pairs = _normalize_scopes_arg(scopes)
        if vault_policy == VolatileVaultPolicy.REACQUIRE_IMMUTABLE_REF:
            if not immutable_ref_uri or not immutable_ref_sha256 or len(immutable_ref_sha256) != 64:
                raise ValueError("REACQUIRE_IMMUTABLE_REF requires immutable_ref_uri and 64-hex immutable_ref_sha256")

        action_dict = dict(action_payload)
        for field_k, expected_v in (
            ("tenant_id", norm_tenant),
            ("requester_principal", canon_req),
            ("tool_name", tool_name),
            ("tool_version", tool_version),
        ):
            if field_k in action_dict and str(action_dict[field_k]) != expected_v:
                raise ValueError(f"action_payload[{field_k!r}] does not match proposal {field_k}")
        action_sha = compute_action_sha256(action_dict)
        action_json = jcs_dumps(action_dict)
        now_ms = _validate_nonneg_i64(self._clock_ms(), "clock_ms")
        exp_ms = now_ms + eff_ttl
        if exp_ms > INT64_MAX:
            raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", "proposal expires_at_ms overflow")
        pid = f"prop-{uuid.uuid4().hex}"
        scopes_json = json.dumps([[a, b] for a, b in scope_pairs], separators=(",", ":"))

        # 2. Release pre-approval hold + insert proposal inside ONE atomic transaction
        with self.ledger.atomic_tx() as tx:
            if pre_approval_reservation_id is not None:
                res_row = self.ledger._load_reservation(tx, pre_approval_reservation_id, for_update=True)
                pre_res = self.ledger._row_to_reservation(res_row)
                if pre_res.scopes != scope_pairs or pre_res.reserved_micro_usd != est:
                    raise BudgetError("BUDGET_INVALID_SCOPE", "pre_approval_reservation does not match proposal scopes/amount")
                self.ledger._release_in_tx(tx, pre_approval_reservation_id, now_ms)
            tx.execute_raw(
                """
                INSERT INTO hitl_proposals (
                    proposal_id, tenant_id, requester_principal, tool_name, tool_version,
                    action_sha256, action_json, immutable_ref_uri, immutable_ref_sha256,
                    vault_policy, status, created_at_ms, expires_at_ms,
                    estimated_micro_usd, scopes_json, executed_reservation_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    pid, norm_tenant, canon_req, tool_name, tool_version,
                    action_sha, action_json, immutable_ref_uri, immutable_ref_sha256,
                    vault_policy.value, ProposalStatus.PENDING.value, now_ms, exp_ms,
                    est, scopes_json,
                ),
            )
        return HITLProposal(
            proposal_id=pid,
            tenant_id=norm_tenant,
            requester_principal=canon_req,
            tool_name=tool_name,
            tool_version=tool_version,
            action_sha256=action_sha,
            immutable_ref_uri=immutable_ref_uri,
            immutable_ref_sha256=immutable_ref_sha256,
            vault_policy=vault_policy,
            status=ProposalStatus.PENDING,
            created_at_ms=now_ms,
            expires_at_ms=exp_ms,
            estimated_micro_usd=est,
            scopes=scope_pairs,
        )

    def get_proposal(self, proposal_id: str) -> HITLProposal:
        with self.ledger.atomic_tx() as tx:
            row = tx.fetchone(
                """
                SELECT proposal_id, tenant_id, requester_principal, tool_name, tool_version,
                       action_sha256, immutable_ref_uri, immutable_ref_sha256, vault_policy,
                       status, created_at_ms, expires_at_ms, estimated_micro_usd, scopes_json,
                       executed_reservation_id
                FROM hitl_proposals WHERE proposal_id = ?
                """,
                (proposal_id,),
            )
            if row is None:
                raise KeyError(f"Unknown HITL proposal: {proposal_id!r}")
            scopes_t = tuple((str(a), str(b)) for a, b in json.loads(row[13]))
            return HITLProposal(
                proposal_id=str(row[0]),
                tenant_id=str(row[1]),
                requester_principal=str(row[2]),
                tool_name=str(row[3]),
                tool_version=str(row[4]),
                action_sha256=str(row[5]),
                immutable_ref_uri=str(row[6]) if row[6] is not None else None,
                immutable_ref_sha256=str(row[7]) if row[7] is not None else None,
                vault_policy=VolatileVaultPolicy(str(row[8])),
                status=ProposalStatus(str(row[9])),
                created_at_ms=int(row[10]),
                expires_at_ms=int(row[11]),
                estimated_micro_usd=int(row[12]),
                scopes=scopes_t,
                executed_reservation_id=str(row[14]) if row[14] is not None else None,
            )

    def authorize_and_dispatch(
        self,
        *,
        proposal_id: str,
        approval_envelope: Dict[str, Any],
        keyring: Mapping[str, ApprovalKeySpec | bytes],
        requester_principal: str,
        requester_principal_type: Optional[PrincipalType] = None,
        initiating_human: Optional[str] = None,
        autonomous_owner_principal: Optional[str] = None,
        deployment_profile: str = "Enterprise Multi-Host VPC",
        allow_local_self_approval: bool = False,
        approver_entitled: bool = False,
        current_action_payload: Optional[Mapping[str, Any]] = None,
        allow_stored_action_only: bool = False,
        reacquired_ref_bytes: Optional[bytes] = None,
        reserve_ttl_ms: int = 300_000,
    ) -> HITLDispatchResult:
        """
        Single atomic transaction following CONFORMANCE_SPEC.md §7.3 precedence:
          1. Verify approval envelope signature/kid/alg/version FIRST.
          2. Read current trusted `now_ms` INSIDE the transaction.
          3. Load pending proposal & verify tenant_id + requester_principal match.
          4. Verify proposal status, expiry, action digest, and immutable ref digest.
          5. Re-reserve budget via shared `BudgetLedgerV2._reserve_in_tx`.
          6. Run `evaluate_approval()` with in-TX atomic nonce consume.
          7. Mark reservation DISPATCHED + audit intent + mark proposal EXECUTED.
        """
        # Step 1: Authenticate envelope BEFORE any dependent lookup or budget mutation
        env_ok, env_err = verify_approval_envelope(approval_envelope, keyring)
        if not env_ok:
            return HITLDispatchResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", env_err)

        try:
            canon_req = canonicalize_existing_principal(requester_principal)
            req_tenant = _principal_tenant(canon_req)
            eff_res_ttl = _validate_nonneg_i64(reserve_ttl_ms, "reserve_ttl_ms")
            if eff_res_ttl <= 0:
                raise BudgetError("BUDGET_INVALID_POLICY", "reserve_ttl_ms must be > 0")
        except Exception as exc:
            return HITLDispatchResult(False, "DENY", "APPROVAL_SOD_VIOLATION", str(exc))

        try:
            self.ledger.require_outermost_tx()
            with self.ledger.atomic_tx() as tx:
                now_ms = _validate_nonneg_i64(self._clock_ms(), "clock_ms")
                suffix = " FOR UPDATE" if tx.is_postgres else ""
                row = tx.fetchone(
                    f"""
                    SELECT proposal_id, tenant_id, requester_principal, tool_name, tool_version,
                           action_sha256, immutable_ref_uri, immutable_ref_sha256, vault_policy,
                           status, expires_at_ms, estimated_micro_usd, scopes_json
                    FROM hitl_proposals
                    WHERE proposal_id = ?{suffix}
                    """,
                    (proposal_id,),
                )
                if row is None:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", f"Unknown proposal {proposal_id!r}")

                stored_tenant = str(row[1])
                stored_req = str(row[2])
                if stored_tenant != req_tenant or stored_req != canon_req:
                    return HITLDispatchResult(
                        False, "DENY", "APPROVAL_SOD_VIOLATION",
                        "Execution principal or tenant does not match bound HITL proposal",
                    )

                status = ProposalStatus(str(row[9]))
                if status != ProposalStatus.PENDING:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_REPLAYED", f"Proposal status is {status.value}, not PENDING")
                exp_ms = int(row[10])
                if now_ms >= exp_ms:
                    tx.execute_raw("UPDATE hitl_proposals SET status = ? WHERE proposal_id = ?", (ProposalStatus.EXPIRED.value, proposal_id))
                    return HITLDispatchResult(False, "DENY", "APPROVAL_EXPIRED", "HITL proposal expired")

                action_sha = str(row[5])
                if current_action_payload is None:
                    if not allow_stored_action_only:
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_DIGEST_MISMATCH",
                            "Execution-time current_action_payload is required to bind approved action",
                        )
                else:
                    live_sha = compute_action_sha256(dict(current_action_payload))
                    if live_sha != action_sha:
                        return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Live action payload diverged from approved proposal")

                vpol = VolatileVaultPolicy(str(row[8]))
                if vpol == VolatileVaultPolicy.REACQUIRE_IMMUTABLE_REF:
                    expected_ref_sha = str(row[7] or "")
                    if reacquired_ref_bytes is None:
                        return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Missing reacquired immutable reference bytes")
                    actual_ref_sha = hashlib.sha256(reacquired_ref_bytes).hexdigest()
                    if actual_ref_sha != expected_ref_sha:
                        return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Reacquired reference digest changed; re-approval required")
                elif vpol == VolatileVaultPolicy.EXPIRE_FAIL_CLOSED and reacquired_ref_bytes is None and row[6]:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_EXPIRED", "Volatile reference expired; fail-closed")

                amt = int(row[11])
                scopes_raw = json.loads(row[12])
                scopes_dict = {str(a): str(b) for a, b in scopes_raw}
                res_id = f"hitl-res-{uuid.uuid4().hex}"
                # Shared checked reservation kernel (rejects empty scopes, overflow, breaker, insufficient funds)
                self.ledger._reserve_in_tx(
                    tx, scopes_dict, amt, ttl_ms=eff_res_ttl, now_ms=now_ms, reservation_id=res_id
                )

                def _tx_consume_nonce(scoped_nonce: str) -> bool:
                    if tx.is_postgres:
                        cur = tx.execute_raw(
                            f"INSERT INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?) ON CONFLICT (nonce) DO NOTHING",
                            (scoped_nonce, res_id, now_ms),
                        )
                    else:
                        cur = tx.execute_raw(
                            f"INSERT OR IGNORE INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?)",
                            (scoped_nonce, res_id, now_ms),
                        )
                    return cur.rowcount == 1

                eval_res: ApprovalEvalResult = evaluate_approval(
                    envelope=approval_envelope,
                    keyring=keyring,
                    computed_action_sha256=action_sha,
                    now_ms=str(now_ms),
                    requester_principal=canon_req,
                    requester_principal_type=requester_principal_type,
                    initiating_human=initiating_human,
                    autonomous_owner_principal=autonomous_owner_principal,
                    consume_nonce_fn=_tx_consume_nonce,
                    require_atomic_nonce_consumer=True,
                    deployment_profile=deployment_profile,
                    allow_local_self_approval=allow_local_self_approval,
                    approver_entitled=approver_entitled,
                )
                if not eval_res.allowed:
                    raise _TxAbort(eval_res.error_code or "APPROVAL_ENVELOPE_INVALID", eval_res.reason)

                audit_intent = {
                    "proposal_id": proposal_id,
                    "action_sha256": action_sha,
                    "tool_name": str(row[3]),
                    "tool_version": str(row[4]),
                    "requester_principal": canon_req,
                    "approver_id": approval_envelope.get("payload", {}).get("approver_id"),
                    "sod_override": eval_res.sod_override,
                    "dispatched_at_ms": str(now_ms),
                }
                dispatched_res = self.ledger._mark_dispatched_in_tx(
                    tx, res_id, nonce=None, audit_intent=audit_intent, now_ms=now_ms
                )
                tx.execute_raw(
                    "UPDATE hitl_proposals SET status = ?, executed_reservation_id = ? WHERE proposal_id = ?",
                    (ProposalStatus.EXECUTED.value, res_id, proposal_id),
                )
                return HITLDispatchResult(
                    allowed=True,
                    decision="ALLOW_DISPATCH",
                    reservation=dispatched_res,
                    sod_override=eval_res.sod_override,
                )
        except _TxAbort as abort:
            return HITLDispatchResult(False, "DENY", abort.code, abort.reason)
        except BudgetError as exc:
            return HITLDispatchResult(False, "DENY", exc.code, exc.message)


class BurnInStepClass(str, Enum):
    OBSERVED = "OBSERVED"
    INTERCEPTED = "INTERCEPTED"
    COUNTERFACTUAL = "COUNTERFACTUAL"


@dataclass(frozen=True)
class BurnInRecord:
    workflow_id: str
    turn_index: int
    step_class: BurnInStepClass
    tool_name: str
    accurate: Optional[bool]
    timestamp_ms: int


@dataclass(frozen=True)
class BurnInReadinessReport:
    observed_count: int
    intercepted_count: int
    counterfactual_count: int
    evaluated_count: int
    accuracy: float
    duration_days: float
    criteria_met: bool
    live_writes_auto_enabled: bool = False
    reasons: Tuple[str, ...] = ()


class DryRunBurnInTracker:
    """Thread-safe `DRY_RUN=true` shadow-mode burn-in tracker."""

    def __init__(
        self,
        *,
        min_days: float = 14.0,
        min_evaluated_steps: int = 50,
        min_accuracy: float = 0.95,
        clock_ms: Optional[Callable[[], int]] = None,
    ):
        self.min_days = float(min_days)
        self.min_evaluated_steps = int(min_evaluated_steps)
        self.min_accuracy = float(min_accuracy)
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._lock = threading.RLock()
        self._records: List[BurnInRecord] = []
        self._diverged_workflows: set[str] = set()
        self._turn_counts: Dict[str, int] = {}

    def record_step(
        self,
        workflow_id: str,
        tool_name: str,
        *,
        intercepted_dry_run_write: bool = False,
        accurate: Optional[bool] = None,
    ) -> BurnInRecord:
        with self._lock:
            idx = self._turn_counts.get(workflow_id, 0)
            self._turn_counts[workflow_id] = idx + 1
            now_ms = int(self._clock_ms())

            if workflow_id in self._diverged_workflows:
                cls = BurnInStepClass.COUNTERFACTUAL
            elif intercepted_dry_run_write:
                cls = BurnInStepClass.INTERCEPTED
                self._diverged_workflows.add(workflow_id)
            else:
                cls = BurnInStepClass.OBSERVED

            rec = BurnInRecord(
                workflow_id=workflow_id,
                turn_index=idx,
                step_class=cls,
                tool_name=tool_name,
                accurate=accurate if cls != BurnInStepClass.COUNTERFACTUAL else None,
                timestamp_ms=now_ms,
            )
            self._records.append(rec)
            return rec

    def evaluate_readiness(self) -> BurnInReadinessReport:
        with self._lock:
            snap = tuple(self._records)
        obs = sum(1 for r in snap if r.step_class == BurnInStepClass.OBSERVED)
        inter = sum(1 for r in snap if r.step_class == BurnInStepClass.INTERCEPTED)
        cf = sum(1 for r in snap if r.step_class == BurnInStepClass.COUNTERFACTUAL)
        scored = [r for r in snap if r.step_class != BurnInStepClass.COUNTERFACTUAL and r.accurate is not None]
        correct = sum(1 for r in scored if r.accurate is True)
        acc = (correct / len(scored)) if scored else 0.0
        if len(snap) >= 2:
            span_ms = max(r.timestamp_ms for r in snap) - min(r.timestamp_ms for r in snap)
            days = span_ms / 86_400_000.0
        else:
            days = 0.0

        reasons: List[str] = []
        if days < self.min_days:
            reasons.append(f"Burn-in duration {days:.2f}d < required {self.min_days:.2f}d")
        if len(scored) < self.min_evaluated_steps:
            reasons.append(f"Evaluated non-counterfactual steps {len(scored)} < required {self.min_evaluated_steps}")
        if acc < self.min_accuracy:
            reasons.append(f"Accuracy {acc:.3f} < required {self.min_accuracy:.3f}")
        reasons.append("Manual operator promotion required; live writes are never auto-enabled")

        return BurnInReadinessReport(
            observed_count=obs,
            intercepted_count=inter,
            counterfactual_count=cf,
            evaluated_count=len(scored),
            accuracy=acc,
            duration_days=days,
            criteria_met=(days >= self.min_days and len(scored) >= self.min_evaluated_steps and acc >= self.min_accuracy),
            live_writes_auto_enabled=False,
            reasons=tuple(reasons),
        )


__all__ = [
    "VolatileVaultPolicy",
    "ProposalStatus",
    "HITLProposal",
    "HITLDispatchResult",
    "HITLApprovalStore",
    "BurnInStepClass",
    "BurnInRecord",
    "BurnInReadinessReport",
    "DryRunBurnInTracker",
]
