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
from zeromcp_jcs import jcs_dumps, parse_json_strict
from zerostack.byok import (
    ApprovalEvalResult,
    ApprovalKeySpec,
    BYOKEnvelope,
    BYOKGuard,
    build_scoped_approval_nonce,
    compute_action_sha256,
    evaluate_approval,
    verify_approval_envelope,
)


def build_canonical_approval_action(
    *,
    tenant_id: str,
    requester_principal: str,
    initiating_human: Optional[str],
    tool_name: str,
    tool_version: str,
    destination: str = "",
    resource_id: str = "",
    canonical_args: Optional[Mapping[str, Any]] = None,
    policy_version: str = "",
    immutable_ref_uri: Optional[str] = None,
    immutable_ref_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Constructs the complete CONFORMANCE_SPEC.md §7.1 canonical approval action object."""
    action: Dict[str, Any] = {
        "tenant_id": str(tenant_id).strip().lower(),
        "requester_principal": str(requester_principal),
        "initiating_human": str(initiating_human) if initiating_human is not None else "",
        "tool_name": str(tool_name),
        "tool_version": str(tool_version),
        "destination": str(destination),
        "resource_id": str(resource_id),
        "canonical_args": dict(canonical_args or {}),
        "policy_version": str(policy_version),
    }
    if immutable_ref_uri is not None or immutable_ref_sha256 is not None:
        action["immutable_ref_uri"] = str(immutable_ref_uri or "")
        action["immutable_ref_sha256"] = str(immutable_ref_sha256 or "")
    return action


def _env_to_json(env: BYOKEnvelope) -> str:
    return json.dumps(
        {
            "envelope_version": env.envelope_version,
            "record_type": env.record_type,
            "tenant_id": env.tenant_id,
            "record_id": env.record_id,
            "key_version": env.key_version,
            "algorithm": env.algorithm,
            "ciphertext_b64": env.ciphertext_b64,
            "nonce_b64": env.nonce_b64,
        },
        separators=(",", ":"),
    )


def _env_from_json(raw: str) -> BYOKEnvelope:
    d = parse_json_strict(raw)
    if type(d) is not dict:
        raise ValueError("BYOK envelope JSON must be an object")
    ev = d.get("envelope_version")
    if type(ev) is not int or ev != 1:
        raise ValueError("BYOK envelope_version must be exact integer 1")
    for k in ("record_type", "tenant_id", "record_id", "key_version", "algorithm", "ciphertext_b64", "nonce_b64"):
        if type(d.get(k)) is not str:
            raise ValueError(f"BYOK envelope field {k!r} must be a string")
    return BYOKEnvelope(
        envelope_version=ev,
        record_type=d["record_type"],
        tenant_id=d["tenant_id"],
        record_id=d["record_id"],
        key_version=d["key_version"],
        algorithm=d["algorithm"],
        ciphertext_b64=d["ciphertext_b64"],
        nonce_b64=d["nonce_b64"],
    )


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
    initiating_human: Optional[str] = None
    autonomous_owner_principal: Optional[str] = None


@dataclass(frozen=True)
class HITLDispatchResult:
    allowed: bool
    decision: str  # "ALLOW_DISPATCH" | "DENY"
    error_code: Optional[str] = None
    reason: str = ""
    reservation: Optional[BudgetReservation] = None
    sod_override: bool = False
    recovered_action: Optional[Dict[str, Any]] = None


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
        byok_guard: Optional[BYOKGuard] = None,
        enforcer_check_fn: Optional[Callable[[Dict[str, Any]], Tuple[bool, Optional[str], str]]] = None,
        killswitch_client: Optional[Any] = None,
        approver_entitlement_fn: Optional[Callable[[str, str, Dict[str, Any]], bool]] = None,
        default_deployment_profile: str = "Enterprise Multi-Host VPC",
        allow_local_self_approval: bool = False,
    ):
        if str(default_deployment_profile) != "Solo/Local":
            if enforcer_check_fn is None:
                raise ValueError("Enterprise HITLApprovalStore requires enforcer_check_fn")
            if killswitch_client is None:
                raise ValueError("Enterprise HITLApprovalStore requires killswitch_client")
            if approver_entitlement_fn is None:
                raise ValueError("Enterprise HITLApprovalStore requires approver_entitlement_fn")
        self.ledger = budget_ledger
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._byok_guard = byok_guard
        self._enforcer_check_fn = enforcer_check_fn
        self._killswitch_client = killswitch_client
        self._approver_entitlement_fn = approver_entitlement_fn
        self._default_deployment_profile = str(default_deployment_profile)
        self._allow_local_self_approval = bool(allow_local_self_approval)
        pg_b = getattr(self.ledger, "_pg_backend", None)
        self._t_proposals = f"{pg_b.table_prefix}hitl_proposals" if pg_b is not None else "hitl_proposals"
        self._init_schema()

    def _init_schema(self) -> None:
        with self.ledger.atomic_tx() as tx:
            tx.execute_raw(
                f"""
                CREATE TABLE IF NOT EXISTS {self._t_proposals} (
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
                """
            )
            # Backward-compatible migration for existing v2.0.0-g3 tables
            for col_name in ("initiating_human", "autonomous_owner_principal"):
                try:
                    if tx.is_postgres:
                        tx.execute_raw(f"ALTER TABLE {self._t_proposals} ADD COLUMN IF NOT EXISTS {col_name} TEXT")
                    else:
                        cols = {str(r[1]) for r in tx.fetchall(f"PRAGMA table_info({self._t_proposals})")}
                        if col_name not in cols:
                            tx.execute_raw(f"ALTER TABLE {self._t_proposals} ADD COLUMN {col_name} TEXT")
                except Exception:
                    pass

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
        initiating_human: Optional[str] = None,
        autonomous_owner_principal: Optional[str] = None,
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
            if immutable_ref_sha256 != immutable_ref_sha256.lower() or not all(c in "0123456789abcdef" for c in immutable_ref_sha256):
                raise ValueError("immutable_ref_sha256 must be lowercase 64-hex SHA-256")
        elif immutable_ref_sha256 is not None:
            if len(immutable_ref_sha256) != 64 or immutable_ref_sha256 != immutable_ref_sha256.lower() or not all(c in "0123456789abcdef" for c in immutable_ref_sha256):
                raise ValueError("immutable_ref_sha256 must be lowercase 64-hex SHA-256")
        if vault_policy == VolatileVaultPolicy.BYOK_ENCRYPTED:
            if self._byok_guard is None or self._byok_guard.provider is None:
                raise ValueError("BYOK_ENCRYPTED requires an injected BYOKGuard with an active BYOKKeyProvider")

        action_dict = dict(action_payload)
        for field_k, expected_v in (
            ("tenant_id", norm_tenant),
            ("requester_principal", canon_req),
            ("tool_name", tool_name),
            ("tool_version", tool_version),
        ):
            if field_k in action_dict and str(action_dict[field_k]) != expected_v:
                raise ValueError(f"action_payload[{field_k!r}] does not match proposal {field_k}")

        raw_ih = initiating_human if initiating_human is not None else action_dict.get("initiating_human")
        if initiating_human is not None and "initiating_human" in action_dict and action_dict["initiating_human"] not in (None, "", initiating_human):
            raise ValueError("action_payload['initiating_human'] contradicts initiating_human argument")
        canon_ih = canonicalize_existing_principal(str(raw_ih)) if raw_ih else None
        if canon_ih is not None and _principal_tenant(canon_ih) != norm_tenant:
            raise ValueError("initiating_human tenant does not match proposal tenant_id")

        raw_owner = autonomous_owner_principal if autonomous_owner_principal is not None else action_dict.get("autonomous_owner_principal")
        if autonomous_owner_principal is not None and "autonomous_owner_principal" in action_dict and action_dict["autonomous_owner_principal"] not in (None, "", autonomous_owner_principal):
            raise ValueError("action_payload['autonomous_owner_principal'] contradicts autonomous_owner_principal argument")
        canon_owner = canonicalize_existing_principal(str(raw_owner)) if raw_owner else None
        if canon_owner is not None and _principal_tenant(canon_owner) != norm_tenant:
            raise ValueError("autonomous_owner_principal tenant does not match proposal tenant_id")

        # ALWAYS construct the complete §7.1 canonical 9-field action (+ ref binding when present)
        _meta_keys = {
            "tenant_id", "requester_principal", "initiating_human",
            "autonomous_owner_principal", "tool_name", "tool_version",
            "destination", "resource_id", "canonical_args", "policy_version",
            "immutable_ref_uri", "immutable_ref_sha256",
        }
        if "canonical_args" in action_dict:
            if not isinstance(action_dict["canonical_args"], Mapping):
                raise ValueError("action_payload['canonical_args'] must be a mapping")
            extra_keys = set(action_dict.keys()) - _meta_keys
            if extra_keys:
                raise ValueError(f"Unexpected top-level keys in canonical action payload: {sorted(extra_keys)}")
            c_args = dict(action_dict["canonical_args"])
        else:
            c_args = {k: v for k, v in action_dict.items() if k not in _meta_keys}
        canonical_action = build_canonical_approval_action(
            tenant_id=norm_tenant,
            requester_principal=canon_req,
            initiating_human=canon_ih,
            tool_name=tool_name,
            tool_version=tool_version,
            destination=str(action_dict.get("destination", "")),
            resource_id=str(action_dict.get("resource_id", "")),
            canonical_args=c_args,
            policy_version=str(action_dict.get("policy_version", "")),
            immutable_ref_uri=immutable_ref_uri,
            immutable_ref_sha256=immutable_ref_sha256,
        )
        action_sha = compute_action_sha256(canonical_action)
        now_ms = _validate_nonneg_i64(self._clock_ms(), "clock_ms")
        exp_ms = now_ms + eff_ttl
        if exp_ms > INT64_MAX:
            raise BudgetError("BUDGET_ARITHMETIC_OVERFLOW", "proposal expires_at_ms overflow")
        pid = f"prop-{uuid.uuid4().hex}"
        scopes_json = json.dumps([[a, b] for a, b in scope_pairs], separators=(",", ":"))

        # P1-3: NEVER persist plaintext sensitive action_json!
        if vault_policy == VolatileVaultPolicy.BYOK_ENCRYPTED:
            assert self._byok_guard is not None
            enc_env = self._byok_guard.protect(
                jcs_dumps(canonical_action).encode("utf-8"),
                record_type="hitl_proposal",
                tenant_id=norm_tenant,
                record_id=pid,
            )
            stored_action_json = _env_to_json(enc_env)
        else:
            stored_action_json = "{}"

        # 2. Release pre-approval hold + insert proposal inside ONE atomic transaction
        with self.ledger.atomic_tx() as tx:
            if pre_approval_reservation_id is not None:
                res_row = self.ledger._load_reservation(tx, pre_approval_reservation_id, for_update=True)
                pre_res = self.ledger._row_to_reservation(res_row)
                if pre_res.scopes != scope_pairs or pre_res.reserved_micro_usd != est:
                    raise BudgetError("BUDGET_INVALID_SCOPE", "pre_approval_reservation does not match proposal scopes/amount")
                self.ledger._release_in_tx(tx, pre_approval_reservation_id, now_ms)
            tx.execute_raw(
                f"""
                INSERT INTO {self._t_proposals} (
                    proposal_id, tenant_id, requester_principal, tool_name, tool_version,
                    action_sha256, action_json, immutable_ref_uri, immutable_ref_sha256,
                    vault_policy, status, created_at_ms, expires_at_ms,
                    estimated_micro_usd, scopes_json, executed_reservation_id,
                    initiating_human, autonomous_owner_principal
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    pid, norm_tenant, canon_req, tool_name, tool_version,
                    action_sha, stored_action_json, immutable_ref_uri, immutable_ref_sha256,
                    vault_policy.value, ProposalStatus.PENDING.value, now_ms, exp_ms,
                    est, scopes_json, canon_ih, canon_owner,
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
            initiating_human=canon_ih,
            autonomous_owner_principal=canon_owner,
        )

    def get_proposal(self, proposal_id: str) -> HITLProposal:
        with self.ledger.atomic_tx() as tx:
            row = tx.fetchone(
                f"""
                SELECT proposal_id, tenant_id, requester_principal, tool_name, tool_version,
                       action_sha256, immutable_ref_uri, immutable_ref_sha256, vault_policy,
                       status, created_at_ms, expires_at_ms, estimated_micro_usd, scopes_json,
                       executed_reservation_id, initiating_human, autonomous_owner_principal
                FROM {self._t_proposals} WHERE proposal_id = ?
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
                initiating_human=str(row[15]) if row[15] is not None else None,
                autonomous_owner_principal=str(row[16]) if row[16] is not None else None,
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
        deployment_profile: Optional[str] = None,
        allow_local_self_approval: Optional[bool] = None,
        approver_entitled: bool = False,
        current_action_payload: Optional[Mapping[str, Any]] = None,
        allow_stored_action_only: bool = False,
        reacquired_ref_bytes: Optional[bytes] = None,
        reserve_ttl_ms: int = 300_000,
        killswitch_scopes: Optional[Mapping[str, str]] = None,
    ) -> HITLDispatchResult:
        """
        Single atomic transaction enforcing CONFORMANCE_SPEC.md §7.3 exact precedence:
          1. Verify approval envelope signature/kid/alg/version FIRST.
          2. Lock proposal row (`FOR UPDATE` on PG), then resample trusted `now_ms`.
          3. Verify action digest match (live vs stored AND envelope binding).
          4. Verify approval/proposal expiry.
          5. Pre-check scoped nonce replay BEFORE SoD/entitlement (non-consuming).
          6. Evaluate SoD (using stored bound initiator/owner) & entitlement.
          7. Verify proposal status PENDING, tenant/requester binding, vault policy
             (BYOK unprotect / immutable ref SHA-256), killswitch & enforcer re-auth.
          8. Reserve budget via shared `_reserve_in_tx` (sanitizing balance details).
          9. Atomically consume scoped nonce + mark DISPATCHED + mark EXECUTED.
        """
        # Step 1: Authenticate envelope BEFORE any dependent lookup or budget mutation (§7.3 step 1)
        env_ok, env_err = verify_approval_envelope(approval_envelope, keyring)
        if not env_ok:
            return HITLDispatchResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", env_err)

        eff_profile = self._default_deployment_profile if deployment_profile is None else deployment_profile
        eff_self_approve = self._allow_local_self_approval if allow_local_self_approval is None else allow_local_self_approval

        try:
            self.ledger.require_outermost_tx()
            with self.ledger.atomic_tx() as tx:
                suffix = " FOR UPDATE" if tx.is_postgres else ""
                row = tx.fetchone(
                    f"""
                    SELECT proposal_id, tenant_id, requester_principal, tool_name, tool_version,
                           action_sha256, action_json, immutable_ref_uri, immutable_ref_sha256,
                           vault_policy, status, expires_at_ms, estimated_micro_usd, scopes_json,
                           initiating_human, autonomous_owner_principal
                    FROM {self._t_proposals}
                    WHERE proposal_id = ?{suffix}
                    """,
                    (proposal_id,),
                )
                # Resample trusted clock AFTER acquiring PG FOR UPDATE lock
                now_ms = _validate_nonneg_i64(self._clock_ms(), "clock_ms")
                if row is None:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", f"Unknown proposal {proposal_id!r}")

                stored_tenant = str(row[1])
                stored_req = str(row[2])
                stored_tool = str(row[3])
                stored_ver = str(row[4])
                action_sha = str(row[5])
                stored_action_json = str(row[6])
                stored_ref_uri = str(row[7]) if row[7] is not None else None
                stored_ref_sha = str(row[8]) if row[8] is not None else None
                vpol = VolatileVaultPolicy(str(row[9]))
                status = ProposalStatus(str(row[10]))
                exp_ms = int(row[11])
                amt = int(row[12])
                scopes_raw = json.loads(row[13])
                stored_ih = str(row[14]) if row[14] is not None else None
                stored_owner = str(row[15]) if row[15] is not None else None

                # Step 2: Action digest binding (§7.3 step 2 — BEFORE expiry/replay/SoD/entitlement)
                _meta_keys = {
                    "tenant_id", "requester_principal", "initiating_human",
                    "autonomous_owner_principal", "tool_name", "tool_version",
                    "destination", "resource_id", "canonical_args", "policy_version",
                    "immutable_ref_uri", "immutable_ref_sha256",
                }
                live_canonical_action: Optional[Dict[str, Any]] = None
                if current_action_payload is None:
                    if not allow_stored_action_only or eff_profile != "Solo/Local":
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_DIGEST_MISMATCH",
                            "Execution-time current_action_payload is required to bind approved action",
                        )
                    computed_sha = action_sha
                else:
                    cur_d = dict(current_action_payload)
                    # Reject ANY contradictory metadata field inside current_action_payload
                    for mf_k, exp_v in (
                        ("tenant_id", stored_tenant),
                        ("requester_principal", stored_req),
                        ("tool_name", stored_tool),
                        ("tool_version", stored_ver),
                    ):
                        if mf_k in cur_d and str(cur_d[mf_k]) != exp_v:
                            return HITLDispatchResult(
                                False, "DENY", "APPROVAL_DIGEST_MISMATCH",
                                f"current_action_payload[{mf_k!r}] contradicts stored proposal {mf_k}",
                            )
                    if "initiating_human" in cur_d and (cur_d["initiating_human"] or None) != stored_ih:
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_DIGEST_MISMATCH",
                            "current_action_payload['initiating_human'] contradicts stored proposal initiating_human",
                        )
                    if "immutable_ref_uri" in cur_d and cur_d["immutable_ref_uri"] != stored_ref_uri:
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_DIGEST_MISMATCH",
                            "current_action_payload['immutable_ref_uri'] contradicts stored immutable_ref_uri",
                        )
                    if "immutable_ref_sha256" in cur_d and cur_d["immutable_ref_sha256"] != stored_ref_sha:
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_DIGEST_MISMATCH",
                            "current_action_payload['immutable_ref_sha256'] contradicts stored immutable_ref_sha256",
                        )
                    if "canonical_args" in cur_d:
                        if not isinstance(cur_d["canonical_args"], Mapping) or (set(cur_d.keys()) - _meta_keys):
                            return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Malformed current_action_payload")
                        cur_cargs = dict(cur_d["canonical_args"])
                    else:
                        cur_cargs = {k: v for k, v in cur_d.items() if k not in _meta_keys}
                    live_canonical_action = build_canonical_approval_action(
                        tenant_id=stored_tenant,
                        requester_principal=stored_req,
                        initiating_human=stored_ih,
                        tool_name=stored_tool,
                        tool_version=stored_ver,
                        destination=str(cur_d.get("destination", "")),
                        resource_id=str(cur_d.get("resource_id", "")),
                        canonical_args=cur_cargs,
                        policy_version=str(cur_d.get("policy_version", "")),
                        immutable_ref_uri=stored_ref_uri,
                        immutable_ref_sha256=stored_ref_sha,
                    )
                    computed_sha = compute_action_sha256(live_canonical_action)
                    if computed_sha != action_sha:
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_DIGEST_MISMATCH",
                            "Live action payload diverged from approved proposal",
                        )

                env_payload = approval_envelope.get("payload", {})
                env_action_sha = env_payload.get("action_sha256")
                if not isinstance(env_action_sha, str) or env_action_sha != computed_sha:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Envelope action_sha256 mismatch")

                # Step 3: Expiry check (§7.3 step 3)
                env_exp_raw = env_payload.get("expires_at_ms")
                try:
                    env_exp_ms = int(env_exp_raw)
                except Exception:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Invalid envelope expires_at_ms")
                if now_ms >= env_exp_ms or now_ms >= exp_ms:
                    if status == ProposalStatus.PENDING and now_ms >= exp_ms:
                        tx.execute_raw(
                            f"UPDATE {self._t_proposals} SET status = ? WHERE proposal_id = ?",
                            (ProposalStatus.EXPIRED.value, proposal_id),
                        )
                    return HITLDispatchResult(False, "DENY", "APPROVAL_EXPIRED", "Approval or HITL proposal expired")

                # Step 4: Non-consuming scoped nonce replay pre-check (§7.3 step 4 BEFORE SoD/entitlement)
                env_nonce = env_payload.get("nonce")
                env_tenant = str(env_payload.get("tenant_id", "")).strip().lower()
                env_kid = str(approval_envelope.get("kid", ""))
                nonce_used = False
                if isinstance(env_nonce, str) and env_nonce.strip(" "):
                    scoped_key = build_scoped_approval_nonce(env_tenant, env_kid, env_nonce)
                    nonce_used = tx.fetchone(f"SELECT 1 FROM {tx.t_nonces} WHERE nonce = ?", (scoped_key,)) is not None
                if nonce_used:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_REPLAYED", "Approval nonce already consumed")

                # Step 5: Profile/principal/TTL validation + SoD binding against STORED proposal values
                if self._default_deployment_profile != "Solo/Local" and eff_profile == "Solo/Local":
                    return HITLDispatchResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Cannot downgrade store deployment_profile to Solo/Local")
                if type(eff_self_approve) is not bool:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "allow_local_self_approval must be a strict bool")
                try:
                    canon_req = canonicalize_existing_principal(requester_principal)
                    req_tenant = _principal_tenant(canon_req)
                    eff_res_ttl = _validate_nonneg_i64(reserve_ttl_ms, "reserve_ttl_ms")
                    if eff_res_ttl <= 0:
                        raise BudgetError("BUDGET_INVALID_POLICY", "reserve_ttl_ms must be > 0")
                except Exception as exc:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_SOD_VIOLATION", str(exc))

                if stored_tenant != req_tenant or stored_req != canon_req:
                    return HITLDispatchResult(
                        False, "DENY", "APPROVAL_SOD_VIOLATION",
                        "Execution principal or tenant does not match bound HITL proposal",
                    )
                if stored_ih is not None:
                    if initiating_human is not None:
                        try:
                            if canonicalize_existing_principal(initiating_human) != stored_ih:
                                return HITLDispatchResult(
                                    False, "DENY", "APPROVAL_SOD_VIOLATION",
                                    "Caller initiating_human contradicts bound proposal initiating_human",
                                )
                        except Exception:
                            return HITLDispatchResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Invalid initiating_human")
                    eff_ih = stored_ih
                else:
                    if initiating_human is not None:
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_SOD_VIOLATION",
                            "Cannot supply initiating_human at dispatch when proposal has no bound initiating_human",
                        )
                    eff_ih = None

                if stored_owner is not None:
                    if autonomous_owner_principal is not None:
                        try:
                            if canonicalize_existing_principal(autonomous_owner_principal) != stored_owner:
                                return HITLDispatchResult(
                                    False, "DENY", "APPROVAL_SOD_VIOLATION",
                                    "Caller autonomous_owner_principal contradicts bound proposal owner",
                                )
                        except Exception:
                            return HITLDispatchResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Invalid autonomous_owner_principal")
                    eff_owner = stored_owner
                else:
                    if autonomous_owner_principal is not None:
                        return HITLDispatchResult(
                            False, "DENY", "APPROVAL_SOD_VIOLATION",
                            "Cannot supply autonomous_owner_principal at dispatch when proposal has no bound owner",
                        )
                    eff_owner = None

                # Resolve entitlement authoritatively (fail-closed outside Solo/Local)
                if self._approver_entitlement_fn is not None:
                    try:
                        eff_entitled = self._approver_entitlement_fn(
                            str(env_payload.get("approver_id", "")),
                            str(env_payload.get("approver_entitlement_ref", "")),
                            live_canonical_action or {"proposal_id": proposal_id, "tenant_id": stored_tenant, "tool_name": stored_tool},
                        ) is True
                    except Exception:
                        eff_entitled = False
                elif eff_profile == "Solo/Local":
                    eff_entitled = approver_entitled
                else:
                    eff_entitled = False

                # Evaluate SoD + entitlement WITHOUT consuming nonce yet
                eval_res: ApprovalEvalResult = evaluate_approval(
                    envelope=approval_envelope,
                    keyring=keyring,
                    computed_action_sha256=computed_sha,
                    now_ms=str(now_ms),
                    requester_principal=canon_req,
                    requester_principal_type=requester_principal_type,
                    initiating_human=eff_ih,
                    autonomous_owner_principal=eff_owner,
                    nonce_already_used=nonce_used,
                    consume_nonce_fn=None,
                    require_atomic_nonce_consumer=False,
                    deployment_profile=eff_profile,
                    allow_local_self_approval=eff_self_approve,
                    approver_entitled=eff_entitled,
                )
                if not eval_res.allowed:
                    return HITLDispatchResult(False, "DENY", eval_res.error_code or "APPROVAL_ENVELOPE_INVALID", eval_res.reason)

                # Step 6: Proposal lifecycle status + vault policy + live killswitch & enforcer re-auth
                if status != ProposalStatus.PENDING:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_REPLAYED", f"Proposal status is {status.value}, not PENDING")

                recovered_action: Optional[Dict[str, Any]] = None
                if vpol == VolatileVaultPolicy.REACQUIRE_IMMUTABLE_REF:
                    expected_ref_sha = stored_ref_sha or ""
                    if reacquired_ref_bytes is None:
                        return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Missing reacquired immutable reference bytes")
                    actual_ref_sha = hashlib.sha256(reacquired_ref_bytes).hexdigest()
                    if actual_ref_sha != expected_ref_sha:
                        return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Reacquired reference digest changed; re-approval required")
                elif vpol == VolatileVaultPolicy.EXPIRE_FAIL_CLOSED:
                    if stored_ref_uri is not None or stored_ref_sha is not None:
                        if reacquired_ref_bytes is None:
                            return HITLDispatchResult(False, "DENY", "APPROVAL_EXPIRED", "Volatile reference expired; fail-closed")
                        if stored_ref_sha is not None and hashlib.sha256(reacquired_ref_bytes).hexdigest() != stored_ref_sha:
                            return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Volatile reference digest changed; re-approval required")
                elif vpol == VolatileVaultPolicy.BYOK_ENCRYPTED:
                    if self._byok_guard is None or self._byok_guard.provider is None:
                        return HITLDispatchResult(False, "DENY", "BYOK_REQUIRED", "BYOKGuard required to unprotect proposal")
                    try:
                        enc_env = _env_from_json(stored_action_json)
                        plain_bytes = self._byok_guard.unprotect(
                            enc_env,
                            expected_tenant_id=stored_tenant,
                            expected_record_type="hitl_proposal",
                            expected_record_id=proposal_id,
                        )
                        recovered = parse_json_strict(plain_bytes.decode("utf-8"))
                        if type(recovered) is not dict or compute_action_sha256(recovered) != action_sha:
                            return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "BYOK-decrypted action digest mismatch")
                        recovered_action = recovered
                    except Exception:
                        return HITLDispatchResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "BYOK-encrypted proposal failed authenticated recovery")

                if self._killswitch_client is not None:
                    ks_scopes = dict(killswitch_scopes) if killswitch_scopes is not None else {}
                    # Mandatory bound scopes can NEVER be omitted or overridden by callers
                    ks_scopes["global"] = "all"
                    ks_scopes["tenant"] = stored_tenant
                    ks_scopes["tool"] = stored_tool
                    ks_scopes["agent"] = stored_req
                    ks_dec = self._killswitch_client.check(ks_scopes, is_sensitive_or_mutating=True)
                    if not ks_dec.allowed:
                        return HITLDispatchResult(False, "DENY", ks_dec.error_code or "KILLSWITCH_ACTIVE", ks_dec.reason)

                if self._enforcer_check_fn is not None:
                    enf_ctx: Dict[str, Any] = {
                        "proposal_id": proposal_id,
                        "tenant_id": stored_tenant,
                        "requester_principal": stored_req,
                        "initiating_human": eff_ih,
                        "autonomous_owner_principal": eff_owner,
                        "tool_name": stored_tool,
                        "tool_version": stored_ver,
                        "action_sha256": action_sha,
                        "canonical_action": live_canonical_action or recovered_action,
                        "immutable_ref_uri": stored_ref_uri,
                        "immutable_ref_sha256": stored_ref_sha,
                        "now_ms": now_ms,
                    }
                    enf_ok, enf_code, enf_reason = self._enforcer_check_fn(enf_ctx)
                    if not enf_ok:
                        return HITLDispatchResult(False, "DENY", enf_code or "DEFAULT_DENY", enf_reason or "Execution-time reauthorization denied")

                # Resample clock before reserve/dispatch after potentially blocking vault/enforcer callbacks
                dispatch_now_ms = _validate_nonneg_i64(self._clock_ms(), "clock_ms")
                if dispatch_now_ms >= env_exp_ms or dispatch_now_ms >= exp_ms:
                    return HITLDispatchResult(False, "DENY", "APPROVAL_EXPIRED", "Approval or HITL proposal expired prior to dispatch")

                # Step 7: Reserve budget via shared kernel (sanitize balance info from public error)
                scopes_dict = {str(a): str(b) for a, b in scopes_raw}
                res_id = f"hitl-res-{uuid.uuid4().hex}"
                try:
                    self.ledger._reserve_in_tx(
                        tx, scopes_dict, amt, ttl_ms=eff_res_ttl, now_ms=dispatch_now_ms, reservation_id=res_id
                    )
                except BudgetError as bexc:
                    if bexc.code == "BUDGET_EXCEEDED":
                        raise _TxAbort("BUDGET_EXCEEDED", "Insufficient budget to dispatch approved HITL proposal")
                    raise _TxAbort(bexc.code, bexc.message)

                # Step 8: Atomically consume scoped nonce + mark DISPATCHED + mark EXECUTED
                scoped_nonce_final = build_scoped_approval_nonce(env_tenant, env_kid, str(env_nonce))
                if tx.is_postgres:
                    cur = tx.execute_raw(
                        f"INSERT INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?) ON CONFLICT (nonce) DO NOTHING",
                        (scoped_nonce_final, res_id, dispatch_now_ms),
                    )
                else:
                    cur = tx.execute_raw(
                        f"INSERT OR IGNORE INTO {tx.t_nonces} (nonce, reservation_id, consumed_at_ms) VALUES (?, ?, ?)",
                        (scoped_nonce_final, res_id, dispatch_now_ms),
                    )
                if cur.rowcount != 1:
                    raise _TxAbort("APPROVAL_REPLAYED", "Approval nonce already consumed atomically")

                audit_intent = {
                    "proposal_id": proposal_id,
                    "action_sha256": action_sha,
                    "tool_name": stored_tool,
                    "tool_version": stored_ver,
                    "requester_principal": canon_req,
                    "initiating_human": eff_ih,
                    "approver_id": env_payload.get("approver_id"),
                    "sod_override": eval_res.sod_override,
                    "dispatched_at_ms": str(dispatch_now_ms),
                }
                dispatched_res = self.ledger._mark_dispatched_in_tx(
                    tx, res_id, nonce=None, audit_intent=audit_intent, now_ms=None
                )
                tx.execute_raw(
                    f"UPDATE {self._t_proposals} SET status = ?, executed_reservation_id = ? WHERE proposal_id = ?",
                    (ProposalStatus.EXECUTED.value, res_id, proposal_id),
                )
                return HITLDispatchResult(
                    allowed=True,
                    decision="ALLOW_DISPATCH",
                    reservation=dispatched_res,
                    sod_override=eval_res.sod_override,
                    recovered_action=recovered_action,
                )
        except _TxAbort as abort:
            return HITLDispatchResult(False, "DENY", abort.code, abort.reason)
        except BudgetError as exc:
            msg = "Insufficient budget to dispatch approved HITL proposal" if exc.code == "BUDGET_EXCEEDED" else exc.message
            return HITLDispatchResult(False, "DENY", exc.code, msg)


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
    "build_canonical_approval_action",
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
