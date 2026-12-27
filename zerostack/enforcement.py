#!/usr/bin/env python3
"""
ZeroStack v2.0 Authoritative Unified Enforcement Pipeline & Policy Snapshots
============================================================================
- Removes self-asserted auth, clock, and runtime-observation fields from `CanonicalOperation`.
- Injects trusted `clock_ms`, `runtime_observer`, `entitlement_resolver`, `data_access_resolver`,
  and `privileged_grant_resolver` into `AuthoritativeEnforcer` (fail-closed defaults).
- Requires atomic `nonce_consumer` when HITL tools are invoked.
- Rechecks `identity.exp` and approval expiration against the trusted clock at entry,
  before final approval/dispatch, and immediately after nonce consumption.
- Resolves tool entry once and binds resolved `version` + `metadata_sha256` into `action_sha256`.
- `PolicySnapshot` deeply validates inputs and always recomputes `snapshot_sha256`.
- `PolicySnapshotManager` enforces strictly monotonic revisions and bounded history on rollback.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroguard, zeromcp  # noqa: F401
from zeromcp_identity import (
    _HUMAN_SCHEMES,
    IdentityContext,
    PrincipalType,
    _has_control_char,
    canonicalize_existing_principal,
    validate_ascii_tenant,
    validate_principal_type_scheme,
)
from zeromcp_jcs import JCSValidationError, clone_strict_json, jcs_sha256, validate_int64_decimal_str
from zeromcp_registry import AccessMode, ToolDecision, ToolEvalResult, ToolRegistry, is_valid_tool_pattern
from zerostack.byok import (
    ApprovalKeySpec,
    BYOKGuard,
    compute_action_sha256,
    evaluate_approval,
    verify_approval_envelope,
)

_ALLOWED_PROFILES = frozenset({"Solo/Local", "Private Sidecar (Loopback/UDS)", "Enterprise Multi-Host VPC"})
_clone_strict_json = clone_strict_json


_ALLOWED_SNAPSHOT_KEYS = frozenset({
    "revision",
    "deny_tools",
    "deny_access_modes",
    "allow_tools",
    "deployment_profile",
    "allow_local_self_approval",
})


@dataclass(frozen=True)
class CanonicalOperation:
    """Normalized operation submitted by callers (carries NO self-asserted auth/clock/observation fields)."""

    entry_point: str  # "gateway" | "sdk" | "mcp" | "worker" | "approval_cli"
    tenant_id: str
    tool_name: str
    tool_version: Optional[str] = None
    destination: str = ""
    resource_id: str = ""
    arguments: Dict[str, Any] = field(default_factory=dict)
    dry_run: bool = False
    approval_envelope: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if type(self.entry_point) is not str or not self.entry_point.strip():
            raise ValueError("CanonicalOperation.entry_point must be a non-empty built-in string")
        for fname in ("tenant_id", "tool_name", "destination", "resource_id"):
            if type(getattr(self, fname)) is not str:
                raise ValueError(f"CanonicalOperation.{fname} must be a built-in string")
        if self.tool_version is not None and type(self.tool_version) is not str:
            raise ValueError("CanonicalOperation.tool_version must be None or a built-in string")
        if type(self.arguments) is not dict:
            raise ValueError("CanonicalOperation.arguments must be a built-in dict")
        if type(self.dry_run) is not bool:
            raise ValueError("CanonicalOperation.dry_run must be a real boolean")
        if self.approval_envelope is not None and type(self.approval_envelope) is not dict:
            raise ValueError("CanonicalOperation.approval_envelope must be None or a built-in dict")


@dataclass(frozen=True)
class PolicySnapshot:
    """Validated, immutable policy snapshot with strictly recomputed SHA-256."""

    revision: int
    deny_tools: Tuple[str, ...] = ()
    deny_access_modes: Tuple[str, ...] = ()
    allow_tools: Optional[Tuple[str, ...]] = None  # None = unset; () = deny ALL
    deployment_profile: str = "Enterprise Multi-Host VPC"
    allow_local_self_approval: bool = False
    snapshot_sha256: str = ""

    def __post_init__(self) -> None:
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("PolicySnapshot revision must be an exact integer >= 1")
        if type(self.allow_local_self_approval) is not bool:
            raise ValueError("allow_local_self_approval must be a boolean")
        if self.deployment_profile not in _ALLOWED_PROFILES:
            raise ValueError(f"Unknown deployment_profile: {self.deployment_profile!r}")
        if not isinstance(self.deny_tools, (list, tuple)) or not all(is_valid_tool_pattern(x) for x in self.deny_tools):
            raise ValueError("deny_tools must be a sequence of valid ASCII glob patterns (no bracket classes)")
        if not isinstance(self.deny_access_modes, (list, tuple)) or not all(isinstance(x, str) and x.isascii() for x in self.deny_access_modes):
            raise ValueError("deny_access_modes must be a sequence of ASCII strings")
        valid_modes = {m.value for m in AccessMode}
        for m in self.deny_access_modes:
            if m.strip(" ").upper() not in valid_modes:
                raise ValueError(f"Unknown access mode in deny_access_modes: {m!r}")
        if self.allow_tools is not None:
            if not isinstance(self.allow_tools, (list, tuple)) or not all(is_valid_tool_pattern(x) for x in self.allow_tools):
                raise ValueError("allow_tools must be None or a sequence of valid ASCII glob patterns (no bracket classes)")
            object.__setattr__(self, "allow_tools", tuple(self.allow_tools))

        object.__setattr__(self, "deny_tools", tuple(self.deny_tools))
        object.__setattr__(self, "deny_access_modes", tuple(m.strip(" ").upper() for m in self.deny_access_modes))

        body = {
            "revision": self.revision,
            "deny_tools": list(self.deny_tools),
            "deny_access_modes": list(self.deny_access_modes),
            "allow_tools": list(self.allow_tools) if self.allow_tools is not None else None,
            "deployment_profile": self.deployment_profile,
            "allow_local_self_approval": self.allow_local_self_approval,
        }
        computed_sha = jcs_sha256(body)
        if self.snapshot_sha256 and self.snapshot_sha256 != computed_sha:
            raise ValueError("Supplied snapshot_sha256 does not match computed snapshot digest")
        object.__setattr__(self, "snapshot_sha256", computed_sha)


class PolicySnapshotManager:
    """Atomic immutable PolicySnapshot store enforcing strictly monotonic revisions."""

    def __init__(self, initial: PolicySnapshot, *, max_history: int = 256):
        self._lock = threading.RLock()
        self._active: PolicySnapshot = initial
        self._history: Dict[int, PolicySnapshot] = {initial.revision: initial}
        self._max_history = max(1, int(max_history))

    @property
    def active(self) -> PolicySnapshot:
        with self._lock:
            return self._active

    def _activate_unlocked(self, candidate: PolicySnapshot) -> PolicySnapshot:
        if candidate.revision <= self._active.revision:
            raise ValueError(
                f"Policy revision must strictly increase (active={self._active.revision}, got={candidate.revision})"
            )
        self._active = candidate
        self._history[candidate.revision] = candidate
        while len(self._history) > self._max_history:
            oldest = min(self._history.keys())
            if oldest == self._active.revision:
                break
            del self._history[oldest]
        return candidate

    def activate(self, candidate: PolicySnapshot) -> PolicySnapshot:
        if not isinstance(candidate, PolicySnapshot):
            raise TypeError("Candidate must be a validated PolicySnapshot")
        with self._lock:
            return self._activate_unlocked(candidate)

    def activate_from_dict(self, raw: Mapping[str, Any]) -> PolicySnapshot:
        if not isinstance(raw, Mapping):
            raise ValueError("Policy snapshot config must be a mapping")
        unknown = set(raw.keys()) - _ALLOWED_SNAPSHOT_KEYS
        if unknown:
            raise ValueError(f"Unknown keys in policy snapshot config: {sorted(unknown)}")
        rev = raw.get("revision")
        if type(rev) is not int or rev < 1:
            raise ValueError("Policy snapshot 'revision' must be a positive exact integer")
        allow_raw = raw.get("allow_tools")
        allow_tuple: Optional[Tuple[str, ...]]
        if allow_raw is None:
            allow_tuple = None
        elif isinstance(allow_raw, (list, tuple)) and all(isinstance(x, str) for x in allow_raw):
            allow_tuple = tuple(allow_raw)
        else:
            raise ValueError("Policy snapshot 'allow_tools' must be null or list of strings")

        self_app = raw.get("allow_local_self_approval", False)
        if type(self_app) is not bool:
            raise ValueError("Policy snapshot 'allow_local_self_approval' must be a real boolean")

        deny_tools_raw = raw.get("deny_tools", ())
        if not isinstance(deny_tools_raw, (list, tuple)) or not all(isinstance(x, str) for x in deny_tools_raw):
            raise ValueError("Policy snapshot 'deny_tools' must be a list or tuple of strings")

        deny_modes_raw = raw.get("deny_access_modes", ())
        if not isinstance(deny_modes_raw, (list, tuple)) or not all(isinstance(x, str) for x in deny_modes_raw):
            raise ValueError("Policy snapshot 'deny_access_modes' must be a list or tuple of strings")

        snap = PolicySnapshot(
            revision=rev,
            deny_tools=tuple(deny_tools_raw),
            deny_access_modes=tuple(deny_modes_raw),
            allow_tools=allow_tuple,
            deployment_profile=raw.get("deployment_profile", "Enterprise Multi-Host VPC"),
            allow_local_self_approval=self_app,
        )
        return self.activate(snap)

    def rollback_to_revision(self, target_revision: int) -> PolicySnapshot:
        if type(target_revision) is not int or target_revision < 1:
            raise ValueError("target_revision must be a positive integer")
        with self._lock:
            prior = self._history.get(target_revision)
            if prior is None:
                raise KeyError(f"Unknown historical policy revision: {target_revision}")
            next_rev = self._active.revision + 1
            rolled = PolicySnapshot(
                revision=next_rev,
                deny_tools=prior.deny_tools,
                deny_access_modes=prior.deny_access_modes,
                allow_tools=prior.allow_tools,
                deployment_profile=prior.deployment_profile,
                allow_local_self_approval=prior.allow_local_self_approval,
            )
            return self._activate_unlocked(rolled)


@dataclass(frozen=True)
class EnforcementDecision:
    allowed: bool
    decision: ToolDecision
    access_mode: AccessMode
    policy_revision: int
    error_code: Optional[str] = None
    reason: str = ""
    sod_override: bool = False
    action_sha256: Optional[str] = None
    authorized_arguments: Optional[Dict[str, Any]] = None
    resolved_version: Optional[str] = None
    resolved_metadata_sha256: Optional[str] = None


def _default_clock_ms() -> str:
    return str(time.time_ns() // 1_000_000)


class AuthoritativeEnforcer:
    """Single authoritative enforcement gate for ZeroStack v2.0 Gate G1 (fail-closed defaults)."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        snapshot_manager: PolicySnapshotManager,
        guard_engine: Optional[zeroguard.ZeroGuardEngine] = None,
        byok_guard: Optional[BYOKGuard] = None,
        approval_keyring: Optional[Mapping[str, ApprovalKeySpec | bytes]] = None,
        nonce_consumer: Optional[Callable[[str], bool]] = None,
        clock_ms: Optional[Callable[[], str]] = None,
        entitlement_resolver: Optional[Callable[[str, CanonicalOperation, IdentityContext], bool]] = None,
        data_access_resolver: Optional[Callable[[CanonicalOperation, IdentityContext], bool]] = None,
        privileged_grant_resolver: Optional[Callable[[CanonicalOperation, IdentityContext], bool]] = None,
        runtime_observer: Optional[Callable[[str, Optional[str]], Mapping[str, Optional[str]]]] = None,
        require_runtime_observations: bool = True,
    ):
        self.registry = registry
        self.snapshot_manager = snapshot_manager
        self.guard_engine = guard_engine
        self.byok_guard = byok_guard or BYOKGuard(required=False)
        self.approval_keyring = dict(approval_keyring or {})
        self.nonce_consumer = nonce_consumer
        self.clock_ms = clock_ms or _default_clock_ms
        self.entitlement_resolver = entitlement_resolver
        self.data_access_resolver = data_access_resolver
        self.privileged_grant_resolver = privileged_grant_resolver
        self.runtime_observer = runtime_observer
        if type(require_runtime_observations) is not bool:
            raise ValueError("require_runtime_observations must be a real boolean")
        self.require_runtime_observations = require_runtime_observations

    def _safe_resolve_bool(self, fn: Optional[Callable[..., bool]], *args: Any) -> bool:
        if fn is None:
            return False
        try:
            return fn(*args) is True
        except Exception:
            return False

    def _read_clock_and_check_identity(
        self,
        identity: IdentityContext,
        snap: PolicySnapshot,
        access_mode: AccessMode = AccessMode.UNCLASSIFIED,
    ) -> Tuple[Optional[str], Optional[EnforcementDecision]]:
        try:
            now_ms_str = str(self.clock_ms())
            now_ms_int = validate_int64_decimal_str(now_ms_str, field_name="now_ms")
        except (JCSValidationError, Exception) as exc:
            return None, EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=access_mode,
                policy_revision=snap.revision,
                error_code="APPROVAL_ENVELOPE_INVALID",
                reason=f"Trusted clock error: {exc}",
            )
        if type(identity.exp) is not int:
            return None, EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=access_mode,
                policy_revision=snap.revision,
                error_code="MISSING_CLAIM",
                reason="Caller IdentityContext.exp must be a real integer",
            )
        if (now_ms_int // 1000) >= identity.exp:
            return None, EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=access_mode,
                policy_revision=snap.revision,
                error_code="TOKEN_EXPIRED",
                reason="Caller IdentityContext expired before dispatch",
            )
        return now_ms_str, None

    def authorize(self, op: CanonicalOperation, identity: IdentityContext) -> EnforcementDecision:
        snap = self.snapshot_manager.active
        if not isinstance(op, CanonicalOperation) or not isinstance(identity, IdentityContext):
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="DEFAULT_DENY",
                reason="Expected CanonicalOperation and IdentityContext instances",
            )
        # 0. Validate exact built-in types & isolate a single detached JSON clone (zero copy.deepcopy)
        try:
            args_snapshot = _clone_strict_json(op.arguments)
        except JCSValidationError as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code=exc.code,
                reason=f"Invalid CanonicalOperation.arguments: {exc}",
            )
        except Exception as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="DEFAULT_DENY",
                reason=f"Invalid CanonicalOperation.arguments: {exc}",
            )
        try:
            approval_snapshot = _clone_strict_json(op.approval_envelope) if op.approval_envelope is not None else None
        except Exception as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="APPROVAL_ENVELOPE_INVALID",
                reason=f"Invalid CanonicalOperation.approval_envelope: {exc}",
            )
        try:
            op_snapshot = CanonicalOperation(
                entry_point=op.entry_point,
                tenant_id=op.tenant_id,
                tool_name=op.tool_name,
                tool_version=op.tool_version,
                destination=op.destination,
                resource_id=op.resource_id,
                arguments=_clone_strict_json(args_snapshot),
                dry_run=op.dry_run,
                approval_envelope=_clone_strict_json(approval_snapshot) if approval_snapshot is not None else None,
            )
        except Exception as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="DEFAULT_DENY",
                reason=f"Invalid CanonicalOperation: {exc}",
            )

        # 1. Strict ASCII tenant validation & exact IdentityContext invariant reassertion (zero callbacks)
        try:
            norm_id_tenant = validate_ascii_tenant(identity.tenant_id)
            norm_op_tenant = validate_ascii_tenant(op_snapshot.tenant_id)
        except ValueError as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="TOKEN_ISS_TENANT_MISMATCH",
                reason=f"Invalid ASCII tenant identifier: {exc}",
            )
        if norm_id_tenant != norm_op_tenant:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="TOKEN_ISS_TENANT_MISMATCH",
                reason="Operation tenant does not match authenticated IdentityContext tenant",
            )
        try:
            canon_pid = canonicalize_existing_principal(identity.principal_id)
            p_scheme, p_tenant, p_id = canon_pid.split(":")
            if p_tenant != norm_id_tenant:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=AccessMode.UNCLASSIFIED,
                    policy_revision=snap.revision,
                    error_code="TOKEN_ISS_TENANT_MISMATCH",
                    reason="IdentityContext principal_id tenant does not match identity tenant_id",
                )
            if not isinstance(identity.principal_type, PrincipalType) or not validate_principal_type_scheme(identity.principal_type, p_scheme):
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=AccessMode.UNCLASSIFIED,
                    policy_revision=snap.revision,
                    error_code="DEFAULT_DENY",
                    reason="IdentityContext principal_type contradicts principal_id scheme",
                )
            if identity.initiating_human is not None:
                ih_canon = canonicalize_existing_principal(identity.initiating_human)
                ih_scheme, ih_tenant, ih_pid = ih_canon.split(":")
                if ih_scheme not in _HUMAN_SCHEMES or ih_tenant != norm_id_tenant:
                    return EnforcementDecision(
                        allowed=False,
                        decision=ToolDecision.DENY,
                        access_mode=AccessMode.UNCLASSIFIED,
                        policy_revision=snap.revision,
                        error_code="TOKEN_ISS_TENANT_MISMATCH",
                        reason="IdentityContext initiating_human must be a same-tenant human principal",
                    )
                if identity.principal_type is PrincipalType.HUMAN and ih_pid != p_id:
                    return EnforcementDecision(
                        allowed=False,
                        decision=ToolDecision.DENY,
                        access_mode=AccessMode.UNCLASSIFIED,
                        policy_revision=snap.revision,
                        error_code="TOKEN_ISS_TENANT_MISMATCH",
                        reason="IdentityContext initiating_human contradicts HUMAN principal_id",
                    )
            if identity.autonomous_owner_principal is not None:
                ow_canon = canonicalize_existing_principal(identity.autonomous_owner_principal)
                ow_scheme, ow_tenant, _ow_pid = ow_canon.split(":")
                if ow_scheme not in _HUMAN_SCHEMES or ow_tenant != norm_id_tenant:
                    return EnforcementDecision(
                        allowed=False,
                        decision=ToolDecision.DENY,
                        access_mode=AccessMode.UNCLASSIFIED,
                        policy_revision=snap.revision,
                        error_code="TOKEN_ISS_TENANT_MISMATCH",
                        reason="IdentityContext autonomous_owner_principal must be a same-tenant human principal",
                    )
        except (ValueError, TypeError) as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="TOKEN_ISS_TENANT_MISMATCH",
                reason=f"Invalid IdentityContext principal binding: {exc}",
            )

        # 1b. Resolve registry entry & lockfile pins atomically BEFORE any trusted callback (incl. clock)
        tool_snap = self.registry.resolve_snapshot(op_snapshot.tool_name, op_snapshot.tool_version)
        if tool_snap is None:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="UNCLASSIFIED_DENY",
                reason="Unknown, invalid, or UNCLASSIFIED tool denied",
            )
        if tool_snap.pin_missing:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=tool_snap.entry.admin_access_mode,
                policy_revision=snap.revision,
                error_code="TOOL_DRIFT_DENIED",
                reason=f"Tool {tool_snap.entry.qualified_id} is not pinned in active lockfile",
                resolved_version=tool_snap.entry.version,
                resolved_metadata_sha256=tool_snap.entry.metadata_sha256,
            )

        # 1c. Initial trusted clock & IdentityContext expiry check
        now_ms_str, clock_err = self._read_clock_and_check_identity(identity, snap, tool_snap.entry.admin_access_mode)
        if clock_err is not None or now_ms_str is None:
            return clock_err  # type: ignore[return-value]
        entry_now_ms_int = validate_int64_decimal_str(now_ms_str, field_name="now_ms")

        def _make_effective_op() -> CanonicalOperation:
            return CanonicalOperation(
                entry_point=op_snapshot.entry_point,
                tenant_id=norm_op_tenant,
                tool_name=tool_snap.entry.name,
                tool_version=tool_snap.entry.version,
                destination=op_snapshot.destination,
                resource_id=op_snapshot.resource_id,
                arguments=_clone_strict_json(args_snapshot),
                dry_run=op_snapshot.dry_run,
                approval_envelope=_clone_strict_json(approval_snapshot) if approval_snapshot is not None else None,
            )

        effective_op = _make_effective_op()

        # 2. Collect trusted runtime observations (NEVER caller-supplied on CanonicalOperation)
        obs_meta: Optional[str] = None
        obs_art: Optional[str] = None
        obs_srv: Optional[str] = None
        if self.runtime_observer is not None:
            try:
                obs = self.runtime_observer(effective_op.tool_name, effective_op.tool_version)
                if not isinstance(obs, Mapping):
                    raise TypeError("runtime_observer must return a mapping")
                obs_vals: Dict[str, Optional[str]] = {}
                for obs_key in ("metadata_sha256", "artifact_sha256", "server_identity"):
                    raw_v = obs.get(obs_key)
                    if raw_v is not None:
                        if type(raw_v) is not str:
                            raise TypeError(f"runtime_observer field {obs_key!r} must be str or None")
                        if obs_key == "server_identity" and not raw_v:
                            raise ValueError("runtime_observer field 'server_identity' cannot be empty")
                        raw_v.encode("utf-8")
                    obs_vals[obs_key] = raw_v
                obs_meta = obs_vals["metadata_sha256"]
                obs_art = obs_vals["artifact_sha256"]
                obs_srv = obs_vals["server_identity"]
            except Exception as exc:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=AccessMode.UNCLASSIFIED,
                    policy_revision=snap.revision,
                    error_code="TOOL_DRIFT_DENIED",
                    reason=f"Trusted runtime observer error: {exc}",
                )
        elif self.require_runtime_observations:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=AccessMode.UNCLASSIFIED,
                policy_revision=snap.revision,
                error_code="TOOL_DRIFT_DENIED",
                reason="Trusted runtime_observer is required when require_runtime_observations=True",
            )

        # 3. Resolve trusted authorization grants internally (NEVER self-asserted by op)
        has_data_access = self._safe_resolve_bool(self.data_access_resolver, _make_effective_op(), identity)
        has_priv_grant = self._safe_resolve_bool(self.privileged_grant_resolver, _make_effective_op(), identity)

        # 4. ToolRegistry 12-step decision ladder against the single resolved snapshot
        try:
            reg_res: ToolEvalResult = self.registry.evaluate_snapshot(
                tool_snap,
                actual_metadata_sha256=obs_meta,
                actual_artifact_sha256=obs_art,
                actual_server_identity=obs_srv,
                require_runtime_observations=self.require_runtime_observations,
                deny_tools=snap.deny_tools,
                deny_access_modes=snap.deny_access_modes,
                allow_tools=snap.allow_tools,
                caller_scopes=sorted(identity.scopes),
                caller_roles=sorted(identity.roles),
                caller_groups=sorted(identity.groups),
                groups_state=identity.groups_state,
                has_data_access_policy=has_data_access,
                has_privileged_grant=has_priv_grant,
                dry_run=effective_op.dry_run,
            )
        except Exception as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=tool_snap.entry.admin_access_mode,
                policy_revision=snap.revision,
                error_code="DEFAULT_DENY",
                reason=f"Registry evaluation failed closed: {exc}",
            )
        if reg_res.decision == ToolDecision.DENY:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=reg_res.access_mode,
                policy_revision=snap.revision,
                error_code=reg_res.error_code,
                reason=reg_res.reason,
            )

        # 5. Pre-dispatch ZeroGuard policy & surrogate egress check (fail closed on exception/non-bool)
        if self.guard_engine is not None:
            try:
                verdict = self.guard_engine.evaluate_tool_call(
                    effective_op.tool_name,
                    _clone_strict_json(args_snapshot),
                    session_id=f"{norm_id_tenant}:{identity.principal_id}",
                    access_mode=reg_res.access_mode.value,
                )
                verdict_allowed = verdict.allowed is True
                verdict_reason = str(getattr(verdict, "reason", "ZeroGuard policy denied"))
            except Exception as exc:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="ACCESS_MODE_DENIED",
                    reason=f"ZeroGuard evaluation failed closed: {exc}",
                )
            if not verdict_allowed:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="ACCESS_MODE_DENIED",
                    reason=verdict_reason,
                )

        # 6. Canonical action digest binding RESOLVED version & metadata digest
        try:
            action_obj = {
                "tenant_id": norm_id_tenant,
                "requester_principal": identity.principal_id,
                "initiating_human": identity.initiating_human,
                "tool_name": op_snapshot.tool_name,
                "tool_version": reg_res.resolved_version or op_snapshot.tool_version or "0.0.0",
                "tool_metadata_sha256": reg_res.resolved_metadata_sha256 or "",
                "destination": op_snapshot.destination,
                "resource_id": op_snapshot.resource_id,
                "canonical_args": _clone_strict_json(args_snapshot),
                "policy_version": str(snap.revision),
            }
            action_sha = compute_action_sha256(action_obj)
        except JCSValidationError as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=reg_res.access_mode,
                policy_revision=snap.revision,
                error_code=exc.code,
                reason=f"Action canonicalization failed: {exc}",
            )
        except (TypeError, ValueError) as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=reg_res.access_mode,
                policy_revision=snap.revision,
                error_code="INVALID_JSON",
                reason=f"Action canonicalization failed: {exc}",
            )

        # Prepare isolated authorized arguments BEFORE final clock checks
        try:
            authorized_args_out = _clone_strict_json(args_snapshot)
        except Exception as exc:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=reg_res.access_mode,
                policy_revision=snap.revision,
                error_code="DEFAULT_DENY",
                reason=f"Argument snapshot preparation failed closed: {exc}",
                action_sha256=action_sha,
            )

        # 7. DRY_RUN shadow interception (does not consume approval nonce)
        if reg_res.decision == ToolDecision.INTERCEPT_SHADOW:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.INTERCEPT_SHADOW,
                access_mode=reg_res.access_mode,
                policy_revision=snap.revision,
                reason=reg_res.reason,
                action_sha256=action_sha,
                resolved_version=reg_res.resolved_version,
                resolved_metadata_sha256=reg_res.resolved_metadata_sha256,
            )

        # 8. Authenticated HITL approval check (verify HMAC BEFORE resolving approver entitlement)
        sod_override = False
        if reg_res.decision == ToolDecision.REQUIRE_APPROVAL:
            if approval_snapshot is None:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.REQUIRE_APPROVAL,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_ENVELOPE_INVALID",
                    reason="HITL approval envelope required",
                    action_sha256=action_sha,
                    resolved_version=reg_res.resolved_version,
                    resolved_metadata_sha256=reg_res.resolved_metadata_sha256,
                )
            env_ok, env_err = verify_approval_envelope(approval_snapshot, self.approval_keyring)
            if not env_ok:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_ENVELOPE_INVALID",
                    reason=env_err,
                    action_sha256=action_sha,
                )
            raw_approver = approval_snapshot["payload"].get("approver_id")
            if not isinstance(raw_approver, str) or _has_control_char(raw_approver) or not raw_approver.strip(" "):
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_ENVELOPE_INVALID",
                    reason="Missing or invalid approver_id",
                    action_sha256=action_sha,
                )
            try:
                entry_app_exp_int = validate_int64_decimal_str(
                    approval_snapshot["payload"].get("expires_at_ms"), field_name="expires_at_ms"
                )
            except JCSValidationError as exc:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_ENVELOPE_INVALID",
                    reason=str(exc),
                    action_sha256=action_sha,
                )
            if entry_now_ms_int >= entry_app_exp_int:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_EXPIRED",
                    reason="Approval already expired at entry timestamp",
                    action_sha256=action_sha,
                )
            try:
                canonical_approver = canonicalize_existing_principal(raw_approver)
            except ValueError as exc:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_SOD_VIOLATION",
                    reason=f"Non-canonical approver_id: {exc}",
                    action_sha256=action_sha,
                )
            approver_entitled = self._safe_resolve_bool(
                self.entitlement_resolver, canonical_approver, _make_effective_op(), identity
            )
            # Re-read trusted clock immediately before final approval & atomic nonce consume
            final_now_ms_str, final_clock_err = self._read_clock_and_check_identity(identity, snap, reg_res.access_mode)
            if final_clock_err is not None or final_now_ms_str is None:
                return final_clock_err  # type: ignore[return-value]
            app_res = evaluate_approval(
                envelope=approval_snapshot,
                keyring=self.approval_keyring,
                computed_action_sha256=action_sha,
                now_ms=final_now_ms_str,
                requester_principal=identity.principal_id,
                requester_principal_type=identity.principal_type,
                initiating_human=identity.initiating_human,
                autonomous_owner_principal=identity.autonomous_owner_principal,
                consume_nonce_fn=self.nonce_consumer,
                require_atomic_nonce_consumer=True,
                deployment_profile=snap.deployment_profile,
                allow_local_self_approval=snap.allow_local_self_approval,
                approver_entitled=approver_entitled,
            )
            if not app_res.allowed:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code=app_res.error_code,
                    reason=app_res.reason,
                    action_sha256=action_sha,
                )
            # Re-read trusted clock AFTER nonce consumption (retains consumed nonce if expired!)
            post_now_str, post_clock_err = self._read_clock_and_check_identity(identity, snap, reg_res.access_mode)
            if post_clock_err is not None or post_now_str is None:
                return post_clock_err  # type: ignore[return-value]
            try:
                post_now_int = validate_int64_decimal_str(post_now_str, field_name="now_ms")
                app_exp_int = validate_int64_decimal_str(
                    approval_snapshot["payload"].get("expires_at_ms"), field_name="expires_at_ms"
                )
            except JCSValidationError as exc:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_ENVELOPE_INVALID",
                    reason=str(exc),
                    action_sha256=action_sha,
                )
            if post_now_int >= app_exp_int:
                return EnforcementDecision(
                    allowed=False,
                    decision=ToolDecision.DENY,
                    access_mode=reg_res.access_mode,
                    policy_revision=snap.revision,
                    error_code="APPROVAL_EXPIRED",
                    reason="Approval expired during nonce consumption",
                    action_sha256=action_sha,
                )
            sod_override = app_res.sod_override
        elif reg_res.decision is ToolDecision.ALLOW_LIVE:
            # Re-read trusted clock immediately before returning non-HITL ALLOW_LIVE
            _final_now, final_clock_err = self._read_clock_and_check_identity(identity, snap, reg_res.access_mode)
            if final_clock_err is not None:
                return final_clock_err
        else:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=reg_res.access_mode,
                policy_revision=snap.revision,
                error_code="DEFAULT_DENY",
                reason="Unrecognized ToolDecision disposition",
            )

        # Recheck policy revision immediately before returning ALLOW_LIVE
        active_rev = self.snapshot_manager.active.revision
        if active_rev != snap.revision:
            return EnforcementDecision(
                allowed=False,
                decision=ToolDecision.DENY,
                access_mode=reg_res.access_mode,
                policy_revision=active_rev,
                error_code="ACCESS_MODE_DENIED",
                reason="Policy snapshot revision changed during authorization",
                action_sha256=action_sha,
            )

        return EnforcementDecision(
            allowed=True,
            decision=ToolDecision.ALLOW_LIVE,
            access_mode=reg_res.access_mode,
            policy_revision=snap.revision,
            sod_override=sod_override,
            action_sha256=action_sha,
            authorized_arguments=authorized_args_out,
            resolved_version=reg_res.resolved_version,
            resolved_metadata_sha256=reg_res.resolved_metadata_sha256,
        )
