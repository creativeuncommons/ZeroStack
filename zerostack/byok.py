#!/usr/bin/env python3
"""
ZeroStack Fail-Closed BYOK Protocol & Authenticated Approval Envelope
=====================================================================
Pure Python standard library implementation for ZeroStack v2.0 Gate G1:
- BYOKKeyProvider protocol requiring an externally vetted AEAD/KMS cipher.
  BYOKGuard.unprotect() REQUIRES trusted expected lookup context
  (expected_tenant_id, expected_record_type, expected_record_id) and rejects
  cross-tenant/cross-record substitution BEFORE decryption.
- Versioned, unambiguous RFC 8785 AAD binding (incl. algorithm).
- Authenticated approval envelope verified with HMAC-SHA256 (>= 32-byte key)
  over the FULL domain-separated envelope (exact 5-key schema, no unknown fields,
  strict int version, strict unpadded base64url) BEFORE trusting any field.
- evaluate_approval() requires an atomic nonce consumer by default (fail-closed)
  and compares canonicalized tenant-scoped principal IDs with explicit PrincipalType.

Zero external dependencies: 100% Python standard library.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Protocol, Tuple

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeromcp  # noqa: F401
from zeromcp_identity import (
    _HUMAN_SCHEMES,
    PrincipalType,
    _b64url_decode_strict,
    _has_control_char,
    canonicalize_existing_principal,
    validate_ascii_tenant,
)
from zeromcp_jcs import MAX_JSON_NODES, JCSValidationError, clone_strict_json, jcs_dumps, jcs_sha256, validate_int64_decimal_str
from zeromcp_registry import is_valid_sha256_hex_lower

APPROVAL_MAC_DOMAIN = "zerostack.approval.v1"
MIN_HMAC_KEY_BYTES = 32
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ENVELOPE_KEYS = frozenset({"envelope_version", "alg", "kid", "payload", "sig"})


def _ct_eq_str(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class BYOKRequiredError(RuntimeError):
    """Raised when BYOK encryption is required but no AEAD/KMS provider is configured or healthy."""


@dataclass(frozen=True)
class BYOKEnvelope:
    """Ciphertext envelope returned by an injected vetted AEAD/KMS provider."""

    envelope_version: int
    record_type: str
    tenant_id: str
    record_id: str
    key_version: str
    algorithm: str
    ciphertext_b64: str
    nonce_b64: str

    def aad_bytes(self) -> bytes:
        return build_byok_aad(
            envelope_version=self.envelope_version,
            record_type=self.record_type,
            tenant_id=self.tenant_id,
            record_id=self.record_id,
            key_version=self.key_version,
            algorithm=self.algorithm,
        )


class BYOKKeyProvider(Protocol):
    """Protocol implemented by an externally vetted AEAD or KMS/HSM provider."""

    def active_key_id(self) -> str:
        ...

    def encrypt(self, plaintext: bytes, aad: bytes, key_version: str) -> Tuple[bytes, bytes]:
        ...

    def decrypt(self, ciphertext: bytes, nonce: bytes, aad: bytes, key_version: str) -> bytes:
        ...


def build_byok_aad(
    *,
    envelope_version: int,
    record_type: str,
    tenant_id: str,
    record_id: str,
    key_version: str,
    algorithm: str = "EXTERNAL_AEAD",
) -> bytes:
    """Builds canonical RFC 8785 AAD bytes preventing cross-table/tenant/algorithm substitution."""
    aad_obj = {
        "algorithm": algorithm,
        "envelope_version": envelope_version,
        "key_version": key_version,
        "record_id": record_id,
        "record_type": record_type,
        "tenant_id": tenant_id,
    }
    return jcs_dumps(aad_obj).encode("utf-8")


class BYOKGuard:
    """Fail-closed guard wrapping an optional injected BYOKKeyProvider."""

    def __init__(self, *, required: bool = False, provider: Optional[BYOKKeyProvider] = None, algorithm: str = "EXTERNAL_AEAD"):
        if type(required) is not bool:
            raise ValueError("BYOKGuard.required must be a strict boolean")
        if not isinstance(algorithm, str) or not algorithm.strip():
            raise ValueError("BYOKGuard.algorithm must be a non-empty string")
        self.required = required
        self.provider = provider
        self.algorithm = algorithm
        if self.required and self.provider is None:
            raise BYOKRequiredError(
                "BYOK encryption is required, but no vetted AEAD/KMS BYOKKeyProvider was supplied. "
                "Refusing startup/persistence (stdlib HMAC is never substituted for encryption)."
            )

    def ensure_ready(self) -> None:
        if self.required and self.provider is None:
            raise BYOKRequiredError("BYOKKeyProvider is missing; refusing protected persistence.")

    def protect(self, plaintext: bytes, *, record_type: str, tenant_id: str, record_id: str) -> BYOKEnvelope:
        if self.provider is None:
            raise BYOKRequiredError("Cannot encrypt artifact without an injected BYOKKeyProvider.")
        key_version = self.provider.active_key_id()
        aad = build_byok_aad(
            envelope_version=1,
            record_type=record_type,
            tenant_id=tenant_id,
            record_id=record_id,
            key_version=key_version,
            algorithm=self.algorithm,
        )
        ciphertext, nonce = self.provider.encrypt(plaintext, aad, key_version)
        if not ciphertext or not nonce:
            raise ValueError("BYOKKeyProvider.encrypt must return non-empty ciphertext and nonce")
        return BYOKEnvelope(
            envelope_version=1,
            record_type=record_type,
            tenant_id=tenant_id,
            record_id=record_id,
            key_version=key_version,
            algorithm=self.algorithm,
            ciphertext_b64=base64.urlsafe_b64encode(ciphertext).decode("ascii").rstrip("="),
            nonce_b64=base64.urlsafe_b64encode(nonce).decode("ascii").rstrip("="),
        )

    def unprotect(
        self,
        envelope: BYOKEnvelope,
        *,
        expected_tenant_id: str,
        expected_record_type: str,
        expected_record_id: str,
    ) -> bytes:
        """
        Decrypts and authenticates an envelope against TRUSTED expected lookup context.
        Prevents copying tenant A's valid envelope into tenant B's storage row.
        """
        if self.provider is None:
            raise BYOKRequiredError("Cannot decrypt artifact without an injected BYOKKeyProvider.")
        if (
            not _ct_eq_str(envelope.tenant_id, expected_tenant_id)
            or not _ct_eq_str(envelope.record_type, expected_record_type)
            or not _ct_eq_str(envelope.record_id, expected_record_id)
        ):
            raise ValueError("BYOK envelope context does not match expected lookup tenant/record_type/record_id")
        if type(envelope.envelope_version) is not int or envelope.envelope_version != 1:
            raise ValueError("BYOK envelope_version must be integer 1")
        if envelope.algorithm != self.algorithm:
            raise ValueError(f"BYOK envelope algorithm mismatch: {envelope.algorithm!r}")
        ciphertext = _b64url_decode_strict(envelope.ciphertext_b64)
        nonce = _b64url_decode_strict(envelope.nonce_b64)
        trusted_aad = build_byok_aad(
            envelope_version=envelope.envelope_version,
            record_type=expected_record_type,
            tenant_id=expected_tenant_id,
            record_id=expected_record_id,
            key_version=envelope.key_version,
            algorithm=self.algorithm,
        )
        return self.provider.decrypt(ciphertext, nonce, trusted_aad, envelope.key_version)


@dataclass(frozen=True)
class ApprovalKeySpec:
    """Trusted key entry pinning algorithm, envelope version, and >=32-byte secret per kid."""

    secret: bytes = field(repr=False)
    pinned_alg: str = "HS256"
    pinned_envelope_version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.secret, bytes) or len(self.secret) < MIN_HMAC_KEY_BYTES:
            raise ValueError(f"ApprovalKeySpec.secret must be bytes of length >= {MIN_HMAC_KEY_BYTES}")
        if self.pinned_alg != "HS256":
            raise ValueError(f"Unsupported ApprovalKeySpec.pinned_alg: {self.pinned_alg!r}")
        if type(self.pinned_envelope_version) is not int or self.pinned_envelope_version != 1:
            raise ValueError("ApprovalKeySpec.pinned_envelope_version must be integer 1")


def _same_human_identity(a: str, b: str) -> bool:
    """Matches exact principal OR same (tenant, principal_id) across human schemes."""
    if a == b:
        return True
    as_, at, ap = a.split(":")
    bs, bt, bp = b.split(":")
    return as_ in _HUMAN_SCHEMES and bs in _HUMAN_SCHEMES and at == bt and ap == bp


@dataclass(frozen=True)
class ApprovalEvalResult:
    allowed: bool
    decision: str  # "ALLOW" | "DENY"
    error_code: Optional[str] = None
    reason: str = ""
    sod_override: bool = False


def build_scoped_approval_nonce(tenant_id: str, kid: str, nonce: str) -> str:
    """Canonical scoped nonce key shared across replay pre-check and atomic consumption."""
    return jcs_dumps([tenant_id, kid, nonce.strip(" ")])


def compute_action_sha256(action: Dict[str, Any]) -> str:
    return jcs_sha256(action)


def _approval_mac_input(envelope_without_sig: Dict[str, Any]) -> bytes:
    wrapped = {
        "domain": APPROVAL_MAC_DOMAIN,
        "envelope_version": envelope_without_sig["envelope_version"],
        "alg": envelope_without_sig["alg"],
        "kid": envelope_without_sig["kid"],
        "payload": envelope_without_sig["payload"],
    }
    return jcs_dumps(wrapped).encode("utf-8")


def sign_approval_envelope(
    payload: Dict[str, Any],
    key: bytes,
    kid: str,
    *,
    envelope_version: int = 1,
    alg: str = "HS256",
) -> Dict[str, Any]:
    if type(alg) is not str or alg != "HS256":
        raise ValueError("Unsupported v2.0 approval envelope alg")
    if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_HMAC_KEY_BYTES:
        raise ValueError(f"Approval signing key must be at least {MIN_HMAC_KEY_BYTES} bytes")
    if type(envelope_version) is not int or envelope_version != 1:
        raise ValueError("envelope_version must be integer 1")
    if type(kid) is not str or not kid:
        raise ValueError("kid must be a non-empty built-in string")
    if type(payload) is not dict:
        raise ValueError("payload must be a built-in dict")
    env = clone_strict_json(
        {
            "envelope_version": envelope_version,
            "alg": alg,
            "kid": kid,
            "payload": payload,
            "sig": "",
        },
        max_nodes=MAX_JSON_NODES,
    )
    mac = hmac.new(bytes(key), _approval_mac_input(env), hashlib.sha256).digest()
    env["sig"] = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
    return env


def verify_approval_envelope(
    envelope: Dict[str, Any],
    keyring: Mapping[str, ApprovalKeySpec | bytes],
) -> Tuple[bool, str]:
    """
    Verifies exact 5-key full domain-separated approval envelope HMAC BEFORE trusting any field.
    Rejects unknown top-level keys, bool envelope_version, keys < 32 bytes, and non-canonical b64url.
    """
    if not isinstance(envelope, dict):
        return False, "Envelope must be a JSON object"
    if set(envelope.keys()) != _ENVELOPE_KEYS:
        return False, "Envelope must contain exactly {envelope_version, alg, kid, payload, sig}"
    if type(envelope["envelope_version"]) is not int:
        return False, "envelope_version must be an exact integer"
    if not isinstance(envelope["payload"], dict) or not isinstance(envelope["sig"], str):
        return False, "Malformed envelope payload or sig"

    kid = envelope["kid"]
    if type(kid) is not str or not kid or kid not in keyring:
        return False, "Unknown or invalid approval key id"
    entry = keyring[kid]
    if isinstance(entry, bytes):
        if len(entry) < MIN_HMAC_KEY_BYTES:
            return False, f"Approval key secret must be at least {MIN_HMAC_KEY_BYTES} bytes"
        try:
            spec = ApprovalKeySpec(secret=entry)
        except ValueError as exc:
            return False, str(exc)
    elif isinstance(entry, ApprovalKeySpec):
        spec = entry
    else:
        return False, "Invalid approval keyring entry"
    if len(spec.secret) < MIN_HMAC_KEY_BYTES:
        return False, f"Approval key secret must be at least {MIN_HMAC_KEY_BYTES} bytes"

    if type(envelope["alg"]) is not str or envelope["alg"] != spec.pinned_alg:
        return False, "Envelope alg does not match pinned alg"
    if envelope["envelope_version"] != spec.pinned_envelope_version:
        return False, "Envelope version does not match pinned version"

    sig_str = envelope["sig"]
    if not _B64URL_RE.fullmatch(sig_str):
        return False, "Signature must use canonical unpadded base64url"
    pad = "=" * ((4 - (len(sig_str) % 4)) % 4)
    if len(pad) == 3:
        return False, "Invalid base64url signature length"
    try:
        mac_input = _approval_mac_input(envelope)
    except (KeyError, TypeError, JCSValidationError) as exc:
        return False, f"Canonicalization error: {exc}"

    expected_sig = hmac.new(spec.secret, mac_input, hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(expected_b64.encode("ascii"), sig_str.encode("ascii")):
        return False, "Envelope HMAC mismatch"
    return True, ""


def evaluate_approval(
    *,
    envelope: Dict[str, Any],
    keyring: Mapping[str, ApprovalKeySpec | bytes],
    computed_action_sha256: str,
    now_ms: str,
    requester_principal: str,
    requester_principal_type: Optional[PrincipalType] = None,
    initiating_human: Optional[str] = None,
    autonomous_owner_principal: Optional[str] = None,
    nonce_already_used: bool = False,
    consume_nonce_fn: Optional[Callable[[str], bool]] = None,
    require_atomic_nonce_consumer: bool = True,
    deployment_profile: str = "Enterprise Multi-Host VPC",
    allow_local_self_approval: bool = False,
    approver_entitled: bool = False,
) -> ApprovalEvalResult:
    """
    Validates an approval envelope in exact CONFORMANCE_SPEC.md Sec 7.3 precedence order.
    - Requires canonical principal IDs (case-normalized GUIDs) before SoD comparison.
    - Requires an atomic nonce consumer by default (fail-closed against replay).
    - `approver_entitled` defaults to False (fail-closed).
    """
    try:
        env_snap = clone_strict_json(envelope)
    except Exception:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Malformed approval envelope structure")
    ok, err = verify_approval_envelope(env_snap, keyring)
    if not ok:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", err)

    payload = env_snap["payload"]
    approved_sha = payload.get("action_sha256")
    if (
        not is_valid_sha256_hex_lower(computed_action_sha256)
        or not is_valid_sha256_hex_lower(approved_sha)
        or not _ct_eq_str(approved_sha, computed_action_sha256)
    ):
        return ApprovalEvalResult(False, "DENY", "APPROVAL_DIGEST_MISMATCH", "Action digest invalid or mismatch")

    try:
        now_val = validate_int64_decimal_str(now_ms, field_name="now_ms")
        exp_val = validate_int64_decimal_str(payload.get("expires_at_ms"), field_name="expires_at_ms")
    except JCSValidationError as exc:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", str(exc))
    if now_val >= exp_val:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_EXPIRED", "Approval has expired")

    nonce = payload.get("nonce")
    if not isinstance(nonce, str) or _has_control_char(nonce) or not nonce.strip(" "):
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Missing or invalid approval nonce")
    if type(nonce_already_used) is not bool or type(require_atomic_nonce_consumer) is not bool:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_REPLAYED", "Replay control flags must be strict booleans")
    if nonce_already_used:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_REPLAYED", "Approval nonce already consumed")
    if type(allow_local_self_approval) is not bool:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Policy override flags must be strict booleans")

    raw_approval_id = payload.get("approval_id")
    if raw_approval_id is not None and (
        not isinstance(raw_approval_id, str) or _has_control_char(raw_approval_id) or not raw_approval_id.strip(" ")
    ):
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Malformed approval_id")
    raw_approved_at = payload.get("approved_at_ms")
    if raw_approved_at is not None:
        try:
            approved_val = validate_int64_decimal_str(raw_approved_at, field_name="approved_at_ms")
        except JCSValidationError as exc:
            return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", str(exc))
        if approved_val > exp_val:
            return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "approved_at_ms cannot exceed expires_at_ms")
    raw_ent_ref = payload.get("approver_entitlement_ref")
    if raw_ent_ref is not None and (
        not isinstance(raw_ent_ref, str) or _has_control_char(raw_ent_ref) or not raw_ent_ref.strip(" ")
    ):
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Malformed approver_entitlement_ref")

    raw_approver = payload.get("approver_id")
    if not isinstance(raw_approver, str) or _has_control_char(raw_approver) or not raw_approver.strip(" "):
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Missing or invalid approver_id")

    raw_payload_tenant = payload.get("tenant_id")
    if not isinstance(raw_payload_tenant, str) or not raw_payload_tenant.strip():
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Missing or non-string payload tenant_id")
    try:
        payload_tenant = validate_ascii_tenant(raw_payload_tenant)
    except ValueError as exc:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", f"Invalid payload tenant_id: {exc}")

    # Canonicalize ALL principals before SoD/tenant comparison (only None means absent!)
    try:
        approver_id = canonicalize_existing_principal(raw_approver)
        req_id = canonicalize_existing_principal(requester_principal)
        init_h = canonicalize_existing_principal(initiating_human) if initiating_human is not None else None
        owner_p = canonicalize_existing_principal(autonomous_owner_principal) if autonomous_owner_principal is not None else None
    except (ValueError, TypeError) as exc:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", f"Non-canonical principal ID: {exc}")

    req_scheme, req_tenant, _req_pid = req_id.split(":")
    if payload_tenant != req_tenant:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_ENVELOPE_INVALID", "Approval payload tenant_id does not match requester tenant")

    approver_scheme, approver_tenant, _approver_pid = approver_id.split(":")
    if approver_scheme not in _HUMAN_SCHEMES:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Approver must be a human principal")
    if approver_tenant != req_tenant:
        return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Approver tenant does not match requester tenant")

    if init_h is not None:
        ih_scheme, ih_tenant, _ih_pid = init_h.split(":")
        if ih_scheme not in _HUMAN_SCHEMES or ih_tenant != req_tenant:
            return ApprovalEvalResult(
                False,
                "DENY",
                "APPROVAL_SOD_VIOLATION",
                "initiating_human must be a human principal in the requester's tenant",
            )

    if owner_p is not None:
        owner_scheme, owner_tenant, _owner_pid = owner_p.split(":")
        if owner_scheme not in _HUMAN_SCHEMES or owner_tenant != req_tenant:
            return ApprovalEvalResult(
                False,
                "DENY",
                "APPROVAL_SOD_VIOLATION",
                "autonomous_owner_principal must be a human principal in the requester's tenant",
            )

    is_solo = deployment_profile == "Solo/Local"
    req_is_nonhuman = req_scheme not in _HUMAN_SCHEMES
    if requester_principal_type is not None:
        if requester_principal_type is PrincipalType.HUMAN:
            if req_scheme not in _HUMAN_SCHEMES:
                return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "HUMAN principal_type contradicts requester scheme")
        elif requester_principal_type is PrincipalType.AGENT or requester_principal_type is PrincipalType.SERVICE:
            if req_scheme in _HUMAN_SCHEMES:
                return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Non-human principal_type contradicts requester scheme")
        else:
            return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Invalid requester_principal_type")

    if not is_solo and req_is_nonhuman and not init_h and not owner_p:
        return ApprovalEvalResult(
            False,
            "DENY",
            "APPROVAL_SOD_VIOLATION",
            "Missing initiating_human (and no registered autonomous_owner_principal) outside Solo/Local",
        )

    sod_conflict = (
        _same_human_identity(approver_id, req_id)
        or (init_h is not None and _same_human_identity(approver_id, init_h))
        or (owner_p is not None and _same_human_identity(approver_id, owner_p))
    )
    sod_override = False
    if sod_conflict:
        if is_solo and allow_local_self_approval:
            sod_override = True
        else:
            return ApprovalEvalResult(False, "DENY", "APPROVAL_SOD_VIOLATION", "Approver violates separation of duties")

    if approver_entitled is not True:
        return ApprovalEvalResult(False, "DENY", "APPROVER_UNENTITLED", "Approver lacks required entitlement")

    if require_atomic_nonce_consumer and consume_nonce_fn is None:
        return ApprovalEvalResult(
            False,
            "DENY",
            "APPROVAL_REPLAYED",
            "Atomic nonce consumer is required to authorize approval execution",
        )

    if consume_nonce_fn is not None:
        scoped_nonce = build_scoped_approval_nonce(payload_tenant, env_snap["kid"], nonce)
        try:
            consumed = consume_nonce_fn(scoped_nonce) is True
        except Exception:
            return ApprovalEvalResult(False, "DENY", "APPROVAL_REPLAYED", "Nonce consumer failed closed")
        if not consumed:
            return ApprovalEvalResult(False, "DENY", "APPROVAL_REPLAYED", "Approval nonce already consumed atomically")

    return ApprovalEvalResult(True, "ALLOW", sod_override=sod_override)
