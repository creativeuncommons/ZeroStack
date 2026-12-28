#!/usr/bin/env python3
"""
ZeroStack v2.0 — Architecture Review Board Report & Claims Audit (`zerostack arb-report`)
==========================================================================================
Pure Python standard library implementation conforming to ADR-018 Decision 12 &
`THREAT_MODEL_AND_FAILURE_MATRIX.md` §7 (Gate G5):
- Exact 7-state evidence vocabulary: `configured`, `tested`, `externally_attested`,
  `absent`, `failed`, `stale`, `unverified`.
- Failed gauntlet receipts block readiness across EVERY profile; external attestations
  NEVER mask or overwrite `EvidenceState.FAILED`.
- Missing test evidence defaults to `unverified` (deleting a receipt never improves readiness).
- Strict JSON parsing (rejects duplicate keys & non-finite numbers) and semantic validation
  of config files (required keys, safe defaults, recursive placeholder scanning).
- `run_claims_audit()` rejects empty/whitespace-only/missing/invalid-UTF-8 files, strips
  Markdown emphasis/blockquotes, and checks negation strictly within the matched clause.

Zero third-party dependencies: 100% Python standard library.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
import sqlite3
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class EvidenceState(str, Enum):
    CONFIGURED = "configured"
    TESTED = "tested"
    EXTERNALLY_ATTESTED = "externally_attested"
    ABSENT = "absent"
    FAILED = "failed"
    STALE = "stale"
    UNVERIFIED = "unverified"


_ISO_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)$"
)
_UNEXPANDED_VAR_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}")


def _default_now_ms() -> int:
    return time.time_ns() // 1_000_000


def _parse_iso_utc_ms(raw: Any) -> Optional[int]:
    if type(raw) is not str or not raw.strip():
        return None
    s = raw.strip()
    if not _ISO_UTC_RE.match(s):
        return None
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = _dt.datetime.fromisoformat(iso)
        return int(dt.timestamp() * 1000)
    except Exception:
        return None


def _parse_json_strict(raw: str) -> Any:
    def _reject_const(val: str) -> Any:
        raise ValueError(f"Non-finite JSON constant rejected: {val}")

    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key rejected: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_reject_const)


def _has_placeholder(obj: Any) -> bool:
    if isinstance(obj, str):
        return bool(_UNEXPANDED_VAR_RE.search(obj))
    if isinstance(obj, dict):
        return any(_has_placeholder(k) or _has_placeholder(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_has_placeholder(x) for x in obj)
    return False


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


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ")


def _check_config_file(cfg_dir: Optional[Path], filename: str) -> Tuple[str, str]:
    """Returns ('ok'|'missing'|'placeholder'|'invalid', detail) with semantic validation."""
    if cfg_dir is None:
        return ("missing", "No config_dir supplied.")
    p = cfg_dir / filename
    if not p.is_file():
        return ("missing", f"{filename} not found.")
    try:
        obj = _parse_json_strict(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return ("invalid", f"{filename} unreadable/invalid strict JSON: {exc}")
    if type(obj) is not dict:
        return ("invalid", f"{filename} root must be a JSON object.")
    if _has_placeholder(obj):
        return ("placeholder", f"{filename} contains unexpanded ${{VAR}} placeholder(s).")
    if filename == "identity_profile.json":
        if obj.get("absent_groups_means_empty") is not False:
            return ("invalid", "identity_profile.json requires absent_groups_means_empty=false.")
        tds = obj.get("trust_domains")
        if type(tds) is not dict or "external_idp" not in tds:
            return ("invalid", "identity_profile.json requires trust_domains.external_idp object.")
        ext = tds["external_idp"]
        if type(ext) is not dict:
            return ("invalid", "trust_domains.external_idp must be an object.")
        algs = ext.get("allowed_algs")
        if not isinstance(algs, list) or not algs or not set(algs).issubset({"RS256", "ES256"}):
            return ("invalid", "external_idp.allowed_algs must be a non-empty subset of ['RS256', 'ES256'].")
        for req_k in ("iss", "aud", "tenant_id", "jwks_url"):
            if type(ext.get(req_k)) is not str or not ext[req_k].strip():
                return ("invalid", f"external_idp.{req_k} must be a non-empty string.")
    elif filename == "egress_policy.json":
        if obj.get("default_action") != "DENY" or obj.get("allow_redirects") is not False:
            return ("invalid", "egress_policy.json requires default_action='DENY' and allow_redirects=false.")
        rules = obj.get("rules")
        if not isinstance(rules, list) or not rules:
            return ("invalid", "egress_policy.json requires non-empty rules array.")
    elif filename == "retention_policy.json":
        routes = obj.get("routes")
        if not isinstance(routes, list) or not routes:
            return ("invalid", "retention_policy.json requires non-empty routes array.")
        for r in routes:
            if type(r) is not dict or not str(r.get("provider", "")).strip() or not str(r.get("endpoint", "")).strip():
                return ("invalid", "retention_policy.json route entries must define provider and endpoint.")
    elif filename == "registry.lock.json":
        tools = obj.get("tools")
        if obj.get("unclassified_policy") != "DENY" or type(tools) is not dict or not tools:
            return ("invalid", "registry.lock.json requires unclassified_policy='DENY' and non-empty tools object.")
        from zeromcp_jcs import jcs_sha256
        for tk, tv in tools.items():
            if type(tv) is not dict or not all(k in tv for k in ("name", "version", "description", "input_schema", "metadata_sha256")):
                return ("invalid", f"registry.lock.json tool {tk!r} missing required pin fields.")
            meta = {k: tv[k] for k in ("name", "version", "description", "input_schema")}
            if tv["metadata_sha256"] != jcs_sha256(meta):
                return ("invalid", f"registry.lock.json tool {tk!r} metadata_sha256 mismatch.")
    return ("ok", f"{filename} validated semantically with no unresolved placeholders.")


@dataclass(frozen=True)
class ControlEvidence:
    control_id: str
    title: str
    state: EvidenceState
    summary: str
    evidence_ref: str = ""
    test_id: str = ""
    tested_at_utc: str = ""
    attestation_owner: str = ""
    expires_at_utc: str = ""

    def resolved(
        self,
        *,
        now_ms: int,
        max_evidence_age_days: int = 30,
        max_future_skew_ms: int = 300_000,
    ) -> "ControlEvidence":
        if type(max_evidence_age_days) is not int or max_evidence_age_days < 1:
            raise ValueError("max_evidence_age_days must be a positive integer")
        if self.state == EvidenceState.EXTERNALLY_ATTESTED:
            if type(self.attestation_owner) is not str or not self.attestation_owner.strip():
                return ControlEvidence(
                    self.control_id, self.title, EvidenceState.UNVERIFIED,
                    f"{self.summary} [downgraded: missing/invalid attestation_owner]",
                    self.evidence_ref, self.test_id, self.tested_at_utc, "", self.expires_at_utc,
                )
            exp_ms = _parse_iso_utc_ms(self.expires_at_utc)
            if exp_ms is None:
                return ControlEvidence(
                    self.control_id, self.title, EvidenceState.UNVERIFIED,
                    f"{self.summary} [downgraded: missing/invalid explicit-UTC (Z) expires_at_utc]",
                    self.evidence_ref, self.test_id, self.tested_at_utc, self.attestation_owner, "",
                )
            if now_ms >= exp_ms:
                return ControlEvidence(
                    self.control_id, self.title, EvidenceState.STALE,
                    f"{self.summary} [expired at {self.expires_at_utc}]",
                    self.evidence_ref, self.test_id, self.tested_at_utc,
                    self.attestation_owner, self.expires_at_utc,
                )
        elif self.state == EvidenceState.TESTED:
            if type(self.test_id) is not str or not self.test_id.strip():
                return ControlEvidence(
                    self.control_id, self.title, EvidenceState.UNVERIFIED,
                    f"{self.summary} [downgraded: missing/invalid test_id]",
                    self.evidence_ref, "", self.tested_at_utc,
                    self.attestation_owner, self.expires_at_utc,
                )
            ts_ms = _parse_iso_utc_ms(self.tested_at_utc)
            if ts_ms is None:
                return ControlEvidence(
                    self.control_id, self.title, EvidenceState.UNVERIFIED,
                    f"{self.summary} [downgraded: missing/invalid explicit-UTC (Z) tested_at_utc]",
                    self.evidence_ref, self.test_id, "",
                    self.attestation_owner, self.expires_at_utc,
                )
            if ts_ms - now_ms > max_future_skew_ms:
                return ControlEvidence(
                    self.control_id, self.title, EvidenceState.UNVERIFIED,
                    f"{self.summary} [downgraded: future tested_at_utc beyond skew]",
                    self.evidence_ref, self.test_id, self.tested_at_utc,
                    self.attestation_owner, self.expires_at_utc,
                )
            if now_ms - ts_ms > max_evidence_age_days * 86_400_000:
                return ControlEvidence(
                    self.control_id, self.title, EvidenceState.STALE,
                    f"{self.summary} [test evidence older than {max_evidence_age_days}d]",
                    self.evidence_ref, self.test_id, self.tested_at_utc,
                    self.attestation_owner, self.expires_at_utc,
                )
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "state": self.state.value,
            "summary": self.summary,
            "evidence_ref": self.evidence_ref,
            "test_id": self.test_id,
            "tested_at_utc": self.tested_at_utc,
            "attestation_owner": self.attestation_owner,
            "expires_at_utc": self.expires_at_utc,
        }


@dataclass(frozen=True)
class ARBReport:
    schema_version: int
    zerostack_version: str
    deployment_profile: str
    generated_at_utc: str
    overall_ready: bool
    state_counts: Dict[str, int]
    controls: Tuple[ControlEvidence, ...]
    claims_note: str = (
        "Client-side controls are defense-in-depth layered on infrastructure boundaries "
        "(VPC egress policy, least-privilege DB roles, IdP, KMS/HSM). HMAC receipts provide "
        "tamper-evident integrity, not cryptographic non-repudiation."
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "zerostack_version": self.zerostack_version,
            "deployment_profile": self.deployment_profile,
            "generated_at_utc": self.generated_at_utc,
            "overall_ready": self.overall_ready,
            "state_counts": dict(self.state_counts),
            "controls": [c.to_dict() for c in self.controls],
            "claims_note": self.claims_note,
        }

    def render_markdown(self) -> str:
        lines = [
            f"# ZeroStack v{self.zerostack_version} Architecture Review Board (ARB) Report",
            "",
            f"- **Deployment Profile:** `{self.deployment_profile}`",
            f"- **Generated (UTC):** `{self.generated_at_utc}`",
            f"- **Overall Ready:** `{'YES' if self.overall_ready else 'NO'}`",
            "- **State Counts:** "
            + ", ".join(f"`{k}`={v}" for k, v in sorted(self.state_counts.items())),
            "",
            "| Control ID | Control | Evidence State | Summary | Reference |",
            "| :--- | :--- | :---: | :--- | :--- |",
        ]
        for c in self.controls:
            ref = c.evidence_ref or c.test_id or c.attestation_owner or "-"
            lines.append(
                f"| `{_md_escape(c.control_id)}` | {_md_escape(c.title)} | `{c.state.value}` | "
                f"{_md_escape(c.summary)} | `{_md_escape(ref)}` |"
            )
        lines.extend(["", f"> **Scope & Evidence Note:** {self.claims_note}", ""])
        return "\n".join(lines)


_KNOWN_CONTROL_IDS = frozenset({
    "python_zero_deps",
    "sqlite_wal_reset_safety",
    "byok_aead_provider",
    "external_idp_obo",
    "retention_policy_manifest",
    "egress_policy_pinning",
    "tool_registry_lockfile",
    "killswitch_monotonic_lease",
    "budget_ledger_i128",
    "audit_outbox_and_erasure",
    "sbom_inventory",
    "rust_parity_binaries",
})


def _find_rust_binary(ws: Path, rel_candidates: Sequence[str]) -> Optional[Path]:
    for rel in rel_candidates:
        p = ws / rel
        if p.is_file():
            return p
    return None


def _read_gauntlet_receipt(ws: Path) -> Tuple[str, str, Dict[str, Any]]:
    receipt_path = ws / "benchmarks" / "gauntlet_receipt.json"
    if not receipt_path.is_file():
        return ("absent", "", {})
    try:
        rec = _parse_json_strict(receipt_path.read_text(encoding="utf-8"))
        if type(rec) is not dict:
            return ("malformed", "", {})
        ts = rec.get("metadata", {}).get("timestamp_utc", "") if isinstance(rec.get("metadata"), dict) else ""
        if type(ts) is not str:
            ts = ""
        op = rec.get("overall_passed")
        if type(op) is not bool:
            return ("malformed", ts, rec)
        return ("passed" if op is True else "failed", ts, rec)
    except Exception:
        return ("malformed", "", {})


def _battery_state(
    g_status: str,
    g_ts: str,
    g_data: Dict[str, Any],
    battery_key: str,
) -> Tuple[EvidenceState, str, str]:
    """Propagates explicit battery failures even when receipt is malformed; requires explicit True."""
    axes = g_data.get("axes", {}) if isinstance(g_data, dict) else {}
    ax7 = axes.get("axis7_v2_security_gauntlet", {}) if isinstance(axes, dict) else {}
    bats = ax7.get("batteries", {}) if isinstance(ax7, dict) else {}
    if isinstance(bats, dict) and battery_key in bats and isinstance(bats[battery_key], dict):
        bp = bats[battery_key].get("passed")
        if bp is False:
            return (EvidenceState.FAILED, f"gauntlet:axis7:{battery_key}", g_ts)
        if isinstance(ax7, dict) and ax7.get("passed") is False:
            return (EvidenceState.FAILED, "gauntlet:axis7", g_ts)
        if bp is True and g_status == "passed" and isinstance(ax7, dict) and ax7.get("passed") is True:
            return (EvidenceState.TESTED, f"gauntlet:axis7:{battery_key}", g_ts)
    if g_status == "failed":
        return (EvidenceState.FAILED, "gauntlet:overall", g_ts)
    return (EvidenceState.UNVERIFIED, "", "")


def generate_arb_report(
    deployment_profile: str = "Solo/Local",
    *,
    workspace_dir: Optional[str | Path] = None,
    config_dir: Optional[str | Path] = None,
    external_attestations: Optional[Mapping[str, Mapping[str, Any]]] = None,
    now_ms: Optional[int] = None,
    max_evidence_age_days: int = 30,
) -> ARBReport:
    """Evaluates 12 ZeroStack v2.0 controls using the strict 7-state evidence vocabulary."""
    valid_profiles = {"Solo/Local", "Private Sidecar (Loopback/UDS)", "Enterprise Multi-Host VPC"}
    if deployment_profile not in valid_profiles:
        raise ValueError(f"Unsupported deployment_profile: {deployment_profile!r}")

    eff_now = int(_default_now_ms() if now_ms is None else now_ms)
    gen_iso = _dt.datetime.fromtimestamp(eff_now / 1000.0, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ws = Path(workspace_dir) if workspace_dir else REPO_ROOT
    cfg_dir = Path(config_dir) if config_dir else None
    ext_map = dict(external_attestations or {})
    unknown_ext = sorted(set(ext_map) - _KNOWN_CONTROL_IDS)
    if unknown_ext:
        raise ValueError(f"Unknown control_id(s) in external_attestations: {unknown_ext}")

    g_status, g_ts, g_data = _read_gauntlet_receipt(ws)
    is_ent = deployment_profile == "Enterprise Multi-Host VPC"
    is_sidecar = deployment_profile == "Private Sidecar (Loopback/UDS)"

    def _apply_ext(ctrl_id: str, default_ev: ControlEvidence) -> ControlEvidence:
        resolved_def = default_ev.resolved(now_ms=eff_now, max_evidence_age_days=max_evidence_age_days)
        # External attestations MUST NEVER mask or overwrite FAILED evidence!
        if resolved_def.state == EvidenceState.FAILED:
            if ctrl_id in ext_map:
                return ControlEvidence(
                    resolved_def.control_id, resolved_def.title, EvidenceState.FAILED,
                    f"{resolved_def.summary} [external attestation refused while control is FAILED]",
                    resolved_def.evidence_ref, resolved_def.test_id, resolved_def.tested_at_utc,
                )
            return resolved_def
        if ctrl_id in ext_map:
            e = ext_map[ctrl_id]
            if not isinstance(e, Mapping):
                return ControlEvidence(
                    ctrl_id, default_ev.title, EvidenceState.UNVERIFIED,
                    "Malformed external attestation entry.", default_ev.evidence_ref,
                )
            owner = e.get("attestation_owner")
            exp = e.get("expires_at_utc")
            ref = e.get("evidence_ref", "")
            summ = e.get("summary", default_ev.summary)
            return ControlEvidence(
                control_id=ctrl_id,
                title=default_ev.title,
                state=EvidenceState.EXTERNALLY_ATTESTED,
                summary=summ if type(summ) is str else default_ev.summary,
                evidence_ref=ref if type(ref) is str else "",
                attestation_owner=owner if type(owner) is str else "",
                expires_at_utc=exp if type(exp) is str else "",
            ).resolved(now_ms=eff_now, max_evidence_age_days=max_evidence_age_days)
        return resolved_def

    controls: List[ControlEvidence] = []

    # 1. Python zero third-party deps
    controls.append(_apply_ext("python_zero_deps", ControlEvidence(
        "python_zero_deps",
        "Zero Third-Party Python Runtime Dependencies (Core)",
        EvidenceState.UNVERIFIED,
        "Run scripts/zerostack-check (or supply external attestation) for verified runtime closure.",
        evidence_ref="scripts/zerostack-check",
    )))

    # 2. SQLite WAL-reset safety / PostgreSQL
    wal_safe = _is_sqlite_wal_reset_safe()
    if is_ent:
        controls.append(_apply_ext("sqlite_wal_reset_safety", ControlEvidence(
            "sqlite_wal_reset_safety",
            "Authoritative State Durability (PostgreSQL / Patched SQLite)",
            EvidenceState.UNVERIFIED,
            f"Multi-host Enterprise mandates PostgreSQL attestation (local SQLite is {sqlite3.sqlite_version}).",
            evidence_ref="budget_v2.py:PostgresBudgetBackend",
        )))
    else:
        controls.append(_apply_ext("sqlite_wal_reset_safety", ControlEvidence(
            "sqlite_wal_reset_safety",
            "SQLite WAL-Reset Safety Check",
            EvidenceState.CONFIGURED if wal_safe else EvidenceState.UNVERIFIED,
            (
                f"SQLite {sqlite3.sqlite_version} is on a WAL-reset patched branch."
                if wal_safe
                else f"SQLite {sqlite3.sqlite_version} requires single_coordinator=True or vendor backport attestation."
            ),
            evidence_ref="budget_v2.py:is_sqlite_wal_reset_safe",
        )))

    # 3. BYOK AEAD/KMS provider
    controls.append(_apply_ext("byok_aead_provider", ControlEvidence(
        "byok_aead_provider",
        "Injected BYOK AEAD/KMS Provider",
        EvidenceState.ABSENT if (is_ent or is_sidecar) else EvidenceState.CONFIGURED,
        (
            "No external AEAD/KMS attestation supplied; fail-closed BYOKGuard active in code."
            if (is_ent or is_sidecar)
            else "Optional in Solo/Local with explicit allow_plaintext_local=True; fails closed otherwise."
        ),
        evidence_ref="zerostack/byok.py:BYOKGuard",
    )))

    # 4. External IdP OBO verifier
    idp_st, idp_msg = _check_config_file(cfg_dir, "identity_profile.json")
    idp_state = (
        EvidenceState.CONFIGURED if idp_st == "ok"
        else (EvidenceState.ABSENT if (is_ent and idp_st == "missing") else EvidenceState.UNVERIFIED)
    )
    controls.append(_apply_ext("external_idp_obo", ControlEvidence(
        "external_idp_obo",
        "External IdP Asymmetric Token Validation (Entra OBO / Okta)",
        idp_state,
        idp_msg,
        evidence_ref="identity_profile.json" if idp_st == "ok" else "CONFORMANCE_SPEC.md#4",
    )))

    # 5. RetentionPolicy manifest (FAILED v5_g2_redteam always takes precedence!)
    ret_st, ret_msg = _check_config_file(cfg_dir, "retention_policy.json")
    b5_st, b5_tid, b5_ts = _battery_state(g_status, g_ts, g_data, "v5_g2_redteam")
    if b5_st == EvidenceState.FAILED:
        r_state, r_tid, r_ts = EvidenceState.FAILED, b5_tid, b5_ts
    elif ret_st == "ok":
        r_state, r_tid, r_ts = EvidenceState.CONFIGURED, "", ""
    elif is_ent:
        r_state, r_tid, r_ts = (EvidenceState.ABSENT if ret_st == "missing" else EvidenceState.UNVERIFIED), "", ""
    elif b5_st == EvidenceState.TESTED:
        r_state, r_tid, r_ts = b5_st, b5_tid, b5_ts
    else:
        r_state, r_tid, r_ts = EvidenceState.UNVERIFIED, "", ""
    controls.append(_apply_ext("retention_policy_manifest", ControlEvidence(
        "retention_policy_manifest",
        "RetentionPolicy Eligibility Manifest & store=false",
        r_state,
        f"{ret_msg} Contractual ZDR requires external attestation.",
        evidence_ref="retention_policy.json" if ret_st == "ok" else "retention_policy.py",
        test_id=r_tid,
        tested_at_utc=r_ts,
    )))

    # 6. EgressPolicy pinning (FAILED v5_g2_redteam always takes precedence!)
    eg_st, eg_msg = _check_config_file(cfg_dir, "egress_policy.json")
    if b5_st == EvidenceState.FAILED:
        e_state, e_tid, e_ts = EvidenceState.FAILED, b5_tid, b5_ts
    elif eg_st == "ok":
        e_state, e_tid, e_ts = EvidenceState.CONFIGURED, "", ""
    elif is_ent:
        e_state, e_tid, e_ts = (EvidenceState.ABSENT if eg_st == "missing" else EvidenceState.UNVERIFIED), "", ""
    elif b5_st == EvidenceState.TESTED:
        e_state, e_tid, e_ts = b5_st, b5_tid, b5_ts
    else:
        e_state, e_tid, e_ts = EvidenceState.UNVERIFIED, "", ""
    controls.append(_apply_ext("egress_policy_pinning", ControlEvidence(
        "egress_policy_pinning",
        "EgressPolicy Single-Resolve IP Pinning (Defense-in-Depth)",
        e_state,
        f"{eg_msg} Authoritative default-deny egress requires VPC network policy.",
        evidence_ref="egress_policy.json" if eg_st == "ok" else "egress_policy.py",
        test_id=e_tid,
        tested_at_utc=e_ts,
    )))

    # 7. ToolRegistry lockfile
    reg_st, reg_msg = _check_config_file(cfg_dir, "registry.lock.json")
    reg_state = (
        EvidenceState.CONFIGURED if reg_st == "ok"
        else (EvidenceState.ABSENT if (is_ent and reg_st == "missing") else EvidenceState.UNVERIFIED)
    )
    controls.append(_apply_ext("tool_registry_lockfile", ControlEvidence(
        "tool_registry_lockfile",
        "Default-Deny ToolRegistry & RFC 8785 Schema Pinning",
        reg_state,
        f"{reg_msg} Detects metadata drift (not hidden remote code changes).",
        evidence_ref="registry.lock.json" if reg_st == "ok" else "zeromcp_registry.py",
    )))

    # 8. Killswitch monotonic lease
    ks_st, ks_tid, ks_ts = _battery_state(g_status, g_ts, g_data, "v3_killswitch")
    controls.append(_apply_ext("killswitch_monotonic_lease", ControlEvidence(
        "killswitch_monotonic_lease",
        "Monotonic-Generation & Lease-Bound Killswitch",
        ks_st,
        "Fail-closed after monotonic lease expiry; persistent ks_high_water across restarts.",
        evidence_ref="killswitch_v2.py",
        test_id=ks_tid,
        tested_at_utc=ks_ts,
    )))

    # 9. BudgetLedgerV2
    b2_st, b2_tid, b2_ts = _battery_state(g_status, g_ts, g_data, "v2_budget_race")
    controls.append(_apply_ext("budget_ledger_i128", ControlEvidence(
        "budget_ledger_i128",
        "Transactional Checked i128 Micro-Dollar BudgetLedgerV2",
        b2_st,
        "Enforces application authorization ceilings (not guaranteed vendor invoice caps).",
        evidence_ref="budget_v2.py",
        test_id=b2_tid,
        tested_at_utc=b2_ts,
    )))

    # 10. Audit outbox & erasable payload separation
    b8_st, b8_tid, b8_ts = _battery_state(g_status, g_ts, g_data, "v8_g4_outbox_otlp_ast")
    controls.append(_apply_ext("audit_outbox_and_erasure", ControlEvidence(
        "audit_outbox_and_erasure",
        "Same-DB Audit Outbox & Erasable Payload Separation",
        b8_st,
        "Chain continuity across tombstones; does not alone establish full GDPR compliance across backups/exports.",
        evidence_ref="audit_outbox_v2.py",
        test_id=b8_tid,
        tested_at_utc=b8_ts,
    )))

    # 11. SBOM inventory
    sbom_dir = ws / "sbom"
    sbom_files = sorted(sbom_dir.glob("zerostack-v*.cdx.json")) if sbom_dir.is_dir() else []
    sbom_ok = False
    if sbom_files:
        try:
            sb = _parse_json_strict(sbom_files[-1].read_text(encoding="utf-8"))
            comps = sb.get("components")
            sbom_ok = sb.get("bomFormat") == "CycloneDX" and isinstance(comps, list) and len(comps) > 0
        except Exception:
            sbom_ok = False
    controls.append(_apply_ext("sbom_inventory", ControlEvidence(
        "sbom_inventory",
        "Offline CycloneDX 1.5 & SPDX 2.3 SBOM Inventory",
        EvidenceState.CONFIGURED if sbom_ok else (EvidenceState.ABSENT if not sbom_files else EvidenceState.UNVERIFIED),
        f"Validated {sbom_files[-1].name}." if sbom_ok else "Run scripts/generate_sbom.py.",
        evidence_ref=sbom_files[-1].name if sbom_files else "",
    )))

    # 12. Rust parity binaries
    rust_bin = _find_rust_binary(ws, (
        "packages/ZeroGuard/zeroguard-rs/target/release/zeroguard",
        "../ZeroGuard/zeroguard-rs/target/release/zeroguard",
    ))
    axes_map = g_data.get("axes", {}) if isinstance(g_data.get("axes"), dict) else {}
    ax3 = axes_map.get("axis3_live_redteam") or axes_map.get("axis3_redteam_and_parity") or {}
    ax3_key = "axis3_live_redteam" if "axis3_live_redteam" in axes_map else "axis3_redteam_and_parity"
    if isinstance(ax3, dict) and ax3.get("passed") is False:
        r_st, r_tid, r_ts = EvidenceState.FAILED, f"gauntlet:{ax3_key}", g_ts
    elif g_status == "failed":
        r_st, r_tid, r_ts = EvidenceState.FAILED, "gauntlet:overall", g_ts
    elif g_status == "passed" and isinstance(ax3, dict) and ax3.get("passed") is True:
        r_st, r_tid, r_ts = EvidenceState.TESTED, f"gauntlet:{ax3_key}", g_ts
    else:
        r_st, r_tid, r_ts = (EvidenceState.CONFIGURED if rust_bin and g_status == "absent" else EvidenceState.UNVERIFIED), "", ""
    controls.append(_apply_ext("rust_parity_binaries", ControlEvidence(
        "rust_parity_binaries",
        "Rust Parity Crates & Shared Conformance Vectors",
        r_st,
        "Shared v2_core_vectors.json parity across Python and zeroguard-rs/zeromcp-rs/zeroleak-rs.",
        evidence_ref="zeroguard-rs/tests/v2_conformance_vectors.rs",
        test_id=r_tid,
        tested_at_utc=r_ts,
    )))

    counts: Dict[str, int] = {s.value: 0 for s in EvidenceState}
    for c in controls:
        counts[c.state.value] += 1

    # Monotonic readiness: failed, stale, malformed, or missing gauntlet receipt ALWAYS blocks!
    blocking = (g_status in ("failed", "malformed", "absent")) or counts["failed"] > 0 or counts["stale"] > 0
    if is_ent:
        blocking = blocking or counts["absent"] > 0 or counts["unverified"] > 0
    elif is_sidecar:
        blocking = blocking or counts["absent"] > 0 or counts["unverified"] > 0

    try:
        from zerostack import __version__ as _zs_ver
    except Exception:
        _zs_ver = "2.1.0"
    return ARBReport(
        schema_version=1,
        zerostack_version=_zs_ver,
        deployment_profile=deployment_profile,
        generated_at_utc=gen_iso,
        overall_ready=not blocking,
        state_counts=counts,
        controls=tuple(controls),
    )


_FORBIDDEN_CLAIM_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("HMAC_ENCRYPTION_CLAIM", re.compile(r"\bhmac[-\s]+encrypt(?:ion|ed)\b", re.I)),
    ("NON_REPUDIATION_CLAIM", re.compile(r"\b(?:provid(?:e|es|ing)|ensur(?:e|es|ing)|offer(?:s|ing)?|guarante(?:e|es|ing|ed))\s+(?:full\s+|cryptographic\s+)?non-repudiation\b|\bcryptographic\s+non-repudiation\b", re.I)),
    ("GUARANTEED_GDPR_CLAIM", re.compile(r"\bguarante(?:e|es|ing|ed)\s+(?:full\s+)?gdpr(?:\s+complian(?:ce|t))?\b|\bfull(?:y)?\s+gdpr\s+complian(?:ce|t)\b", re.I)),
    ("GLOBAL_SUBMS_KILLSWITCH_CLAIM", re.compile(r"\bglobal\s+(?:<\s*1\s*ms|sub-millisecond)\s+killswitch\b", re.I)),
    ("GUARANTEED_ZERO_VENDOR_INVOICE_CLAIM", re.compile(r"\bguaranteed\s+maximum\s+vendor\s+invoice\b", re.I)),
)

_NEGATION_PREFIX_RE = re.compile(r"\b(?:not(?!\s+only\b)|never|no(?!\s+(?:setup|extra|config)\b)|does\s+not|cannot|do\s+not|forbid|remove|rather\s+than)\b", re.I)


@dataclass(frozen=True)
class ClaimsFinding:
    code: str
    file: str
    line_no: int
    excerpt: str


@dataclass(frozen=True)
class ClaimsAuditResult:
    passed: bool
    files_scanned: int
    findings: Tuple[ClaimsFinding, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "files_scanned": self.files_scanned,
            "findings": [
                {"code": f.code, "file": f.file, "line_no": f.line_no, "excerpt": f.excerpt}
                for f in self.findings
            ],
        }


def _strip_md(text: str) -> str:
    import unicodedata as _ud
    text = _ud.normalize("NFKC", text)
    text = text.replace("\u2010", "-").replace("\u2011", "-").replace("\u2012", "-").replace("\u2013", "-")
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"^\s*>+\s*", "", text, flags=re.M)
    text = re.sub(r"[*_`]+", "", text)
    return text


def run_claims_audit(doc_paths: Sequence[str | Path]) -> ClaimsAuditResult:
    """Scans docs for prohibited overstated claims; fails closed on empty/missing/blank/bad-UTF8 inputs."""
    findings: List[ClaimsFinding] = []
    scanned = 0
    if not doc_paths:
        return ClaimsAuditResult(
            passed=False, files_scanned=0,
            findings=(ClaimsFinding("CLAIMS_AUDIT_EMPTY_INPUT", "", 0, "No documents supplied to claims audit."),),
        )
    for dp in doc_paths:
        p = Path(dp)
        if not p.is_file():
            findings.append(ClaimsFinding("CLAIMS_AUDIT_MISSING_FILE", str(dp), 0, "Referenced file does not exist."))
            continue
        try:
            raw = p.read_text(encoding="utf-8", errors="strict")
        except Exception as exc:
            findings.append(ClaimsFinding("CLAIMS_AUDIT_READ_ERROR", str(dp), 0, str(exc)[:160]))
            continue
        if not raw.strip():
            findings.append(ClaimsFinding("CLAIMS_AUDIT_EMPTY_FILE", str(dp), 0, "Document contains no substantive content."))
            continue
        scanned += 1
        # Iterate blank-line blocks with accurate line numbers
        line_no = 1
        for m_para in re.finditer(r"(?:[^\n]+(?:\n|$))+", raw):
            para = m_para.group(0)
            para_line = raw.count("\n", 0, m_para.start()) + 1
            flat = re.sub(r"\s+", " ", _strip_md(para)).strip()
            if flat:
                for code, pat in _FORBIDDEN_CLAIM_PATTERNS:
                    for m in pat.finditer(flat):
                        prefix = flat[max(0, m.start() - 35):m.start()]
                        clause = re.split(r"[.;:!?,]", prefix)[-1]
                        if _NEGATION_PREFIX_RE.search(clause):
                            continue
                        findings.append(ClaimsFinding(code, str(dp), para_line, flat[max(0, m.start() - 25):m.end() + 45][:160]))
            line_no = para_line
    return ClaimsAuditResult(passed=not findings and scanned > 0, files_scanned=scanned, findings=tuple(findings))


__all__ = [
    "EvidenceState",
    "ControlEvidence",
    "ARBReport",
    "generate_arb_report",
    "ClaimsFinding",
    "ClaimsAuditResult",
    "run_claims_audit",
]
