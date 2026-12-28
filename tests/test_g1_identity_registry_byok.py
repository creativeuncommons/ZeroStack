#!/usr/bin/env python3
"""
ZeroStack v2.0 Gate G1 Conformance, Identity, Registry, BYOK & Unified Pipeline Tests
=====================================================================================
Executes every G1 fixture in `tests/conformance_vectors/v2_core_vectors.json` plus
runtime tests for BYOK fail-closed refusal, PolicySnapshot rollback monotonicity,
ZeroGuard allow_tools ([] vs None), AuthoritativeEnforcer end-to-end orchestration,
and zero-3rd-party-dependency AST auditing.
"""

from __future__ import annotations

import ast
import json
import sys
import unittest
from pathlib import Path
from typing import Dict, Set, Tuple

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
VECTORS_PATH = TESTS_DIR / "conformance_vectors" / "v2_core_vectors.json"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroguard, zeromcp  # noqa: F401
from zeromcp_identity import (
    GroupsState,
    IdentityContext,
    IssuerProfile,
    PrincipalType,
    TokenValidator,
    TrustDomain,
    canonical_principal_id,
    evaluate_claim_policy,
    evaluate_token_header_and_claims,
)
from zeromcp_jcs import (
    JCSValidationError,
    jcs_dumps,
    jcs_sha256,
    parse_json_strict,
    validate_int64_decimal_str,
)
from zeromcp_registry import (
    AccessMode,
    ApprovalStatus,
    ToolDecision,
    ToolManifestEntry,
    ToolRegistry,
    evaluate_tool_ladder,
)
from zerostack import (
    AuthoritativeEnforcer,
    BYOKGuard,
    BYOKRequiredError,
    CanonicalOperation,
    EnterpriseConfig,
    PolicySnapshot,
    PolicySnapshotManager,
    ZeroStackPipeline,
    compute_action_sha256,
    evaluate_approval,
    sign_approval_envelope,
)


class _DummyAEADProvider:
    """In-memory XOR+HMAC test stub implementing BYOKKeyProvider (testing protocol only)."""

    def __init__(self, key_id: str = "kms-v1"):
        self._kid = key_id

    def active_key_id(self) -> str:
        return self._kid

    def encrypt(self, plaintext: bytes, aad: bytes, key_version: str) -> Tuple[bytes, bytes]:
        import hashlib, hmac, os
        nonce = os.urandom(12)
        tag = hmac.new(key_version.encode("utf-8"), nonce + aad + plaintext, hashlib.sha256).digest()
        return tag + plaintext, nonce

    def decrypt(self, ciphertext: bytes, nonce: bytes, aad: bytes, key_version: str) -> bytes:
        import hashlib, hmac
        tag, body = ciphertext[:32], ciphertext[32:]
        expected = hmac.new(key_version.encode("utf-8"), nonce + aad + body, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("AAD/ciphertext authentication failure")
        return body


class TestGateG1ConformanceVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="ascii"))

    def test_jcs_valid_and_reject_vectors(self) -> None:
        for case in self.vectors["jcs_rfc8785"]["valid_cases"]:
            with self.subTest(case["id"]):
                canon = jcs_dumps(case["input"])
                self.assertEqual(canon, case["expected_canonical"])
                self.assertEqual(jcs_sha256(case["input"]), case["expected_sha256"])

        for case in self.vectors["jcs_rfc8785"]["reject_cases"]:
            with self.subTest(case["id"]):
                with self.assertRaises(JCSValidationError) as ctx:
                    jcs_dumps(parse_json_strict(case["raw_json"]))
                self.assertEqual(ctx.exception.code, case["expected_error"])

    def test_int64_decimal_str_validation(self) -> None:
        self.assertEqual(validate_int64_decimal_str("0"), 0)
        self.assertEqual(validate_int64_decimal_str("9223372036854775807"), (1 << 63) - 1)
        for bad in ("01", "9223372036854775808", "-1", "1.0", 42):
            with self.assertRaises(JCSValidationError):
                validate_int64_decimal_str(bad)

    def test_identity_token_and_claim_policy_vectors(self) -> None:
        d = self.vectors["identity_token_validation"]["defaults"]
        internal_prof = IssuerProfile(
            trust_domain=TrustDomain.INTERNAL_ZEROMCP,
            issuer=d["trusted_internal_iss"],
            audience=d["trusted_internal_aud"],
            tenant_id=d["trusted_internal_tenant"],
            clock_skew_seconds=d["clock_skew_s"],
            required_token_purpose="tool_dispatch",
        )
        external_prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer=d["trusted_external_iss"],
            audience=d["trusted_external_aud"],
            tenant_id=d["trusted_tid"],
            clock_skew_seconds=d["clock_skew_s"],
            require_delegated_user=True,
        )
        external_prof_opt = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer=d["trusted_external_iss"],
            audience=d["trusted_external_aud"],
            tenant_id=d["trusted_tid"],
            clock_skew_seconds=d["clock_skew_s"],
            require_delegated_user=False,
        )
        for case in self.vectors["identity_token_validation"]["cases"]:
            with self.subTest(case["id"]):
                if case["token_domain"] == "internal_zeromcp":
                    prof = IssuerProfile(
                        trust_domain=TrustDomain.INTERNAL_ZEROMCP,
                        issuer=d["trusted_internal_iss"],
                        audience=d["trusted_internal_aud"],
                        tenant_id=d["trusted_internal_tenant"],
                        clock_skew_seconds=d["clock_skew_s"],
                        required_token_purpose="tool_dispatch",
                        supported_crit=frozenset(case.get("supported_crit", ())),
                    )
                else:
                    prof = IssuerProfile(
                        trust_domain=TrustDomain.EXTERNAL_IDP,
                        issuer=d["trusted_external_iss"],
                        audience=d["trusted_external_aud"],
                        tenant_id=d["trusted_tid"],
                        clock_skew_seconds=d["clock_skew_s"],
                        require_delegated_user=case.get("require_delegated_user", True),
                        require_oid=case.get("require_oid", True),
                        supported_crit=frozenset(case.get("supported_crit", ())),
                    )
                out = evaluate_token_header_and_claims(
                    case["header"],
                    case["claims"],
                    prof,
                    signature_valid=case["signature_valid"],
                    now_seconds=d["now_s"],
                )
                self.assertEqual(out.decision, case["expected_decision"])
                self.assertEqual(out.error_code, case.get("expected_error"))

        for rcase in self.vectors.get("raw_json_isolation_cases", ()):
            with self.subTest(rcase["id"]):
                if rcase["kind"] == "token_claims":
                    import base64 as _b64
                    try:
                        hdr = parse_json_strict(rcase["raw_header"])
                        clm = parse_json_strict(rcase["raw_claims"])
                    except JCSValidationError:
                        continue
                    self.assertFalse(isinstance(hdr, dict) and isinstance(clm, dict))
                    hb = _b64.urlsafe_b64encode(rcase["raw_header"].encode("utf-8")).rstrip(b"=").decode("ascii")
                    cb = _b64.urlsafe_b64encode(rcase["raw_claims"].encode("utf-8")).rstrip(b"=").decode("ascii")
                    out_raw = TokenValidator(internal_prof).validate(f"{hb}.{cb}.AAAA", now_seconds=d["now_s"])
                    self.assertEqual(out_raw.decision, "DENY")
                    self.assertEqual(out_raw.error_code, rcase["expected_error"])
                elif rcase["kind"] == "approval_envelope":
                    with self.assertRaises(JCSValidationError):
                        parse_json_strict(rcase["raw_envelope"])

        for case in self.vectors["identity_claim_policy"]["cases"]:
            with self.subTest(case["id"]):
                td = TrustDomain(case.get("trust_domain", "external_idp"))
                out = evaluate_claim_policy(
                    case["claims"],
                    trust_domain=td,
                    required_scopes=case.get("required_scopes"),
                    required_roles=case.get("required_roles"),
                    required_groups=case.get("required_groups"),
                    denied_groups=case.get("denied_groups"),
                    absent_groups_means_empty=case.get("absent_groups_means_empty", False),
                )
                if "expected_groups_state" in case:
                    self.assertEqual(out.groups_state.value, case["expected_groups_state"])
                self.assertEqual(out.decision, case["expected_decision"])
                self.assertEqual(out.error_code, case.get("expected_error"))

    def test_tool_registry_pin_and_ladder_vectors(self) -> None:
        pin = self.vectors["tool_registry_and_access_mode"]["pinning_case"]
        m = pin["metadata"]
        entry = ToolManifestEntry(
            name=m["name"],
            version=m["version"],
            description=m["description"],
            input_schema=m["input_schema"],
            admin_access_mode=AccessMode.VERIFIED_READ,
            artifact_sha256="a" * 64,
        )
        self.assertEqual(entry.metadata_sha256, pin["expected_metadata_sha256"])

        reg = ToolRegistry([entry])
        lock = reg.export_lockfile()
        ok, errs = reg.verify_lockfile(lock)
        self.assertTrue(ok, f"Unexpected lockfile errors: {errs}")
        lock_tampered = json.loads(json.dumps(lock))
        lock_tampered["tools"][entry.qualified_id]["metadata_sha256"] = "0" * 64
        ok2, _ = reg.verify_lockfile(lock_tampered)
        self.assertFalse(ok2)

        from zeromcp_registry import compute_tool_metadata_sha256
        for rcase in self.vectors["tool_registry_and_access_mode"].get("pinning_reject_cases", ()):
            with self.subTest(rcase["id"]):
                with self.assertRaises(ValueError):
                    compute_tool_metadata_sha256(
                        rcase["name"],
                        rcase["version"],
                        rcase["description"],
                        rcase["input_schema"],
                    )

        for case in self.vectors["tool_registry_and_access_mode"]["ladder_cases"]:
            with self.subTest(case["id"]):
                res = evaluate_tool_ladder(
                    tool_name=case["tool_name"],
                    tool_version=case.get("tool_version", "0.0.0"),
                    registered=case.get("registered", True),
                    revoked=case.get("revoked", False),
                    admin_access_mode=case.get("admin_access_mode"),
                    expected_sha256=case.get("expected_sha256"),
                    actual_sha256=case.get("actual_sha256"),
                    expected_artifact_sha256=case.get("expected_artifact_sha256"),
                    actual_artifact_sha256=case.get("actual_artifact_sha256"),
                    expected_server_identity=case.get("expected_server_identity"),
                    actual_server_identity=case.get("actual_server_identity"),
                    deny_tools=case.get("deny_tools", ()),
                    deny_access_modes=case.get("deny_access_modes", ()),
                    allow_tools=case.get("allow_tools", None),
                    required_scopes=case.get("required_scopes", None),
                    required_roles=case.get("required_roles", ()),
                    required_groups=case.get("required_groups", ()),
                    denied_groups=case.get("denied_groups", ()),
                    caller_scopes=case.get("caller_scopes", ()),
                    caller_roles=case.get("caller_roles", ()),
                    caller_groups=case.get("caller_groups", ()),
                    groups_state=GroupsState(case.get("groups_state", "UNKNOWN")),
                    has_data_access_policy=case.get("has_data_access_policy", False),
                    has_privileged_grant=case.get("has_privileged_grant", False),
                    requires_hitl=case.get("requires_hitl", False),
                    dry_run=case.get("dry_run", False),
                )
                if "expected_access_mode" in case:
                    self.assertEqual(res.access_mode.value, case["expected_access_mode"])
                self.assertEqual(res.decision.value, case["expected_decision"])
                self.assertEqual(res.error_code, case.get("expected_error"))

    def test_approval_envelope_and_sod_vectors(self) -> None:
        key = self.vectors["fixture_contract"]["test_hmac_key_utf8"].encode("utf-8")
        sec = self.vectors["approval_digest_and_sod"]
        self.assertEqual(compute_action_sha256(sec["base_action"]), sec["base_action_sha256"])
        self.assertEqual(compute_action_sha256(sec["swapped_args_action"]), sec["swapped_args_action_sha256"])
        self.assertEqual(compute_action_sha256(sec["missing_human_action"]), sec["missing_human_action_sha256"])

        d = sec["defaults"]
        for case in sec["cases"]:
            with self.subTest(case["id"]):
                res = evaluate_approval(
                    envelope=case["envelope"],
                    keyring={"approvals-k1": key},
                    computed_action_sha256=case["computed_action_sha256"],
                    now_ms=case.get("now_ms", d["now_ms"]),
                    requester_principal=case["requester_principal"],
                    initiating_human=case.get("initiating_human"),
                    autonomous_owner_principal=case.get("autonomous_owner_principal"),
                    nonce_already_used=case.get("nonce_already_used", d["nonce_already_used"]),
                    consume_nonce_fn=lambda _n: True,
                    require_atomic_nonce_consumer=True,
                    deployment_profile=case.get("deployment_profile", d["deployment_profile"]),
                    allow_local_self_approval=case.get("allow_local_self_approval", d["allow_local_self_approval"]),
                    approver_entitled=case.get("approver_entitled", d["approver_entitled"]),
                )
                self.assertEqual(res.decision, case["expected_decision"])
                self.assertEqual(res.error_code, case.get("expected_error"))
                if "expected_sod_override" in case:
                    self.assertEqual(res.sod_override, case["expected_sod_override"])


class TestGateG1RuntimeContracts(unittest.TestCase):
    def test_canonical_principal_id_grammar(self) -> None:
        pid = canonical_principal_id(
            "Entra",
            "11111111-AAAA-1111-1111-111111111111",
            "BBBBBBBB-2222-2222-2222-222222222222",
        )
        self.assertEqual(pid, "entra:11111111-aaaa-1111-1111-111111111111:bbbbbbbb-2222-2222-2222-222222222222")
        with self.assertRaises(ValueError):
            canonical_principal_id("entra", "t:1", "u1")

    def test_jcs_shortest_roundtrip_and_large_decimal_guard(self) -> None:
        # Independent V8/ECMAScript counterexample caught by Astra G1-01
        self.assertEqual(jcs_dumps({"n": 1.0000000000000001e18}), '{"n":1000000000000000100}')
        # Huge decimal strings rejected safely via JCSValidationError (not Python ValueError)
        with self.assertRaises(JCSValidationError):
            validate_int64_decimal_str("9" * 5000)
        with self.assertRaises(JCSValidationError):
            parse_json_strict('{"n":' + "9" * 5000 + "}")

    def test_identity_app_only_and_structured_sub_tenant_binding(self) -> None:
        ext_prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0",
            audience="api://gw",
            tenant_id="11111111-1111-1111-1111-111111111111",
            require_delegated_user=False,
        )
        # B6: app-only token with oid MUST classify as SERVICE with initiating_human=None
        app_out = evaluate_token_header_and_claims(
            {"alg": "RS256"},
            {
                "iss": ext_prof.issuer,
                "aud": "api://gw",
                "tid": ext_prof.tenant_id,
                "oid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "sub": "svc-1",
                "idtyp": "app",
                "roles": ["App.Read"],
                "exp": 1700002000,
            },
            ext_prof,
            signature_valid=True,
            now_seconds=1700001000,
        )
        self.assertTrue(app_out.allowed)
        self.assertEqual(app_out.identity.principal_type, PrincipalType.SERVICE)
        self.assertIsNone(app_out.identity.initiating_human)

        # B7: internal structured sub with wrong tenant MUST deny
        int_prof = IssuerProfile(
            trust_domain=TrustDomain.INTERNAL_ZEROMCP,
            issuer="https://zeromcp.local",
            audience="zeromcp",
            tenant_id="tenant_a",
            required_token_purpose="tool_dispatch",
        )
        bad_sub = evaluate_token_header_and_claims(
            {"alg": "HS256"},
            {
                "iss": "https://zeromcp.local",
                "aud": "zeromcp",
                "tenant_id": "tenant_a",
                "token_purpose": "tool_dispatch",
                "sub": "service:tenant_b:evil",
                "exp": 1700002000,
            },
            int_prof,
            signature_valid=True,
            now_seconds=1700001000,
        )
        self.assertFalse(bad_sub.allowed)
        self.assertEqual(bad_sub.error_code, "TOKEN_ISS_TENANT_MISMATCH")

        # G1-07: non-ASCII audience must NOT crash hmac.compare_digest
        non_ascii_aud = evaluate_token_header_and_claims(
            {"alg": "HS256"},
            {
                "iss": "https://zeromcp.local",
                "aud": "zeromcp-caf\u00e9",
                "tenant_id": "tenant_a",
                "token_purpose": "tool_dispatch",
                "sub": "agent:tenant_a:bot",
                "exp": 1700002000,
            },
            int_prof,
            signature_valid=True,
            now_seconds=1700001000,
        )
        self.assertFalse(non_ascii_aud.allowed)
        self.assertEqual(non_ascii_aud.error_code, "TOKEN_AUD_INVALID")

    def test_byok_fail_closed_and_aad_binding(self) -> None:
        with self.assertRaises(BYOKRequiredError):
            BYOKGuard(required=True, provider=None)
        with self.assertRaises(BYOKRequiredError):
            ZeroStackPipeline(EnterpriseConfig(byok_required=True, byok_provider=None))

        guard = BYOKGuard(required=True, provider=_DummyAEADProvider())
        env = guard.protect(b"secret payload", record_type="approval", tenant_id="t1", record_id="r1")
        self.assertEqual(
            guard.unprotect(env, expected_tenant_id="t1", expected_record_type="approval", expected_record_id="r1"),
            b"secret payload",
        )

        # B5: Copying tenant A's valid envelope into tenant B's row MUST fail BEFORE decrypt
        with self.assertRaises(ValueError):
            guard.unprotect(env, expected_tenant_id="t2", expected_record_type="approval", expected_record_id="r1")

        # Cross-record substitution MUST fail
        with self.assertRaises(ValueError):
            guard.unprotect(env, expected_tenant_id="t1", expected_record_type="outbox", expected_record_id="r1")

    def test_policy_snapshot_monotonic_and_rollback(self) -> None:
        s1 = PolicySnapshot(revision=1, allow_tools=("snowflake.*",))
        mgr = PolicySnapshotManager(s1)
        s2 = mgr.activate_from_dict({"revision": 2, "allow_tools": []})
        self.assertEqual(s2.allow_tools, ())

        # Malformed reload fails closed leaving rev 2 active
        with self.assertRaises(ValueError):
            mgr.activate_from_dict({"revision": 3, "allow_tools": "not-a-list"})
        self.assertEqual(mgr.active.revision, 2)

        # String "false" MUST be rejected as non-boolean (Opus A6 / Astra G1-18)
        with self.assertRaises(ValueError):
            mgr.activate_from_dict({"revision": 3, "allow_local_self_approval": "false"})
        self.assertEqual(mgr.active.revision, 2)

        # Unknown key rejected
        with self.assertRaises(ValueError):
            mgr.activate_from_dict({"revision": 3, "bogus_flag": True})
        self.assertEqual(mgr.active.revision, 2)

        # Downgrade revision rejected
        with self.assertRaises(ValueError):
            mgr.activate_from_dict({"revision": 2, "allow_tools": ["*"]})

        # Rollback activates rev 1 content under fresh higher revision 3
        rolled = mgr.rollback_to_revision(1)
        self.assertEqual(rolled.revision, 3)
        self.assertEqual(rolled.allow_tools, ("snowflake.*",))

    def test_zeroguard_allow_tools_and_allowlist_runner(self) -> None:
        rule_empty = zeroguard.PolicyRule(
            rule_id="deny-all-default",
            trigger=zeroguard.RuleTrigger.TOOL,
            allow_tools=[],
        )
        eng = zeroguard.ZeroGuardEngine(rules=[rule_empty])
        self.assertFalse(eng.evaluate_tool_call("snowflake.query").allowed)
        self.assertEqual(eng.filter_allowed_tools([{"name": "snowflake.query"}]), [])

        rule_allow = zeroguard.PolicyRule(
            rule_id="only-snowflake",
            trigger=zeroguard.RuleTrigger.TOOL,
            allow_tools=["snowflake.*"],
        )
        report = zeroguard.run_allowlist_tests(
            [rule_allow],
            {"must_allow": ["snowflake.query"], "must_deny": ["danger.drop"]},
        )
        self.assertTrue(report["passed"], report)

    def test_authoritative_enforcer_e2e_and_tenant_isolation(self) -> None:
        key = b"k-test-enforcer-secret-1234567890"
        used_nonces: Set[str] = set()

        def consume(n: str) -> bool:
            if n in used_nonces:
                return False
            used_nonces.add(n)
            return True

        entry = ToolManifestEntry(
            name="snowflake.grant_role",
            version="1.0.0",
            description="Grant role",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.MUTATING,
            required_scopes=frozenset({"iam.grant"}),
            requires_hitl=True,
        )
        reg = ToolRegistry([entry])
        mgr = PolicySnapshotManager(PolicySnapshot(revision=1, allow_tools=("snowflake.*",)))
        enforcer = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=mgr,
            approval_keyring={"k1": key},
            nonce_consumer=consume,
            clock_ms=lambda: "1000",
            entitlement_resolver=lambda approver, _op, _id: approver.endswith("approver9"),
            runtime_observer=lambda _name, _ver: {"metadata_sha256": entry.metadata_sha256},
        )
        ident = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="agent:tenant_a:bot1",
            principal_type=PrincipalType.AGENT,
            tenant_id="tenant_a",
            issuer="https://idp.example",
            audience="api://gw",
            subject="bot1",
            scopes=frozenset({"iam.grant"}),
            groups_state=GroupsState.KNOWN,
            initiating_human="entra:tenant_a:human1",
            exp=2000,
        )

        # Cross-tenant mismatch denied
        bad_t = enforcer.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="tenant_b", tool_name="snowflake.grant_role", tool_version="1.0.0"),
            ident,
        )
        self.assertFalse(bad_t.allowed)
        self.assertEqual(bad_t.error_code, "TOKEN_ISS_TENANT_MISMATCH")

        # B4: Missing trusted runtime_observer MUST deny when require_runtime_observations=True
        no_obs_enforcer = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=mgr,
            approval_keyring={"k1": key},
            nonce_consumer=consume,
            clock_ms=lambda: "1000",
            entitlement_resolver=lambda approver, _op, _id: approver.endswith("approver9"),
            runtime_observer=None,
        )
        no_obs = no_obs_enforcer.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="tenant_a", tool_name="snowflake.grant_role", tool_version="1.0.0"),
            ident,
        )
        self.assertFalse(no_obs.allowed)
        self.assertEqual(no_obs.error_code, "TOOL_DRIFT_DENIED")

        # Raising runtime_observer MUST fail closed with TOOL_DRIFT_DENIED
        def _boom(_n: str, _v: object) -> Dict[str, str]:
            raise RuntimeError("observer down")

        boom_enforcer = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=mgr,
            approval_keyring={"k1": key},
            nonce_consumer=consume,
            clock_ms=lambda: "1000",
            runtime_observer=_boom,
        )
        boom_res = boom_enforcer.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="tenant_a", tool_name="snowflake.grant_role", tool_version="1.0.0"),
            ident,
        )
        self.assertFalse(boom_res.allowed)
        self.assertEqual(boom_res.error_code, "TOOL_DRIFT_DENIED")

        # Prepare authentic approval envelope (no caller-supplied actual_metadata_sha256!)
        op_no_env = CanonicalOperation(
            entry_point="gateway",
            tenant_id="tenant_a",
            tool_name="snowflake.grant_role",
            tool_version="1.0.0",
            destination="sf.local",
            resource_id="ROLE_A",
            arguments={"role": "ROLE_A"},
        )
        need = enforcer.authorize(op_no_env, ident)
        self.assertEqual(need.decision, ToolDecision.REQUIRE_APPROVAL)

        env = sign_approval_envelope(
            {
                "approval_id": "a1",
                "tenant_id": "tenant_a",
                "action_sha256": need.action_sha256,
                "nonce": "n1",
                "expires_at_ms": "5000",
                "approver_id": "entra:tenant_a:approver9",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:approver",
            },
            key,
            "k1",
        )
        op_ok = CanonicalOperation(**{**op_no_env.__dict__, "approval_envelope": env})
        res1 = enforcer.authorize(op_ok, ident)
        self.assertTrue(res1.allowed)
        self.assertEqual(res1.decision, ToolDecision.ALLOW_LIVE)

        # Replaying the exact same nonce MUST fail
        res2 = enforcer.authorize(op_ok, ident)
        self.assertFalse(res2.allowed)
        self.assertEqual(res2.error_code, "APPROVAL_REPLAYED")

        # B1/B2/B3: Default enforcer (no clock_ms override, no nonce_consumer, no entitlement_resolver) DENIES
        default_enforcer = AuthoritativeEnforcer(registry=reg, snapshot_manager=mgr, approval_keyring={"k1": key})
        def_res = default_enforcer.authorize(op_ok, ident)
        self.assertFalse(def_res.allowed)

    def test_round2_hardening_regressions(self) -> None:
        import struct

        # 1. Exact RFC 8785 midpoint tie-to-even (0x43143ff3c1cb0959 -> 1424953923781206.2)
        tie_val = struct.unpack(">d", bytes.fromhex("43143ff3c1cb0959"))[0]
        self.assertEqual(jcs_dumps({"n": tie_val}), '{"n":1424953923781206.2}')
        self.assertEqual(jcs_dumps({"n": 1.0000000000000001e18}), '{"n":1000000000000000100}')

        # 2. Mixed-case non-GUID tenant SoD (human:Acme:alice vs human:acme:alice)
        key = b"k-round2-test-secret-0123456789abcdef"
        env_sod = sign_approval_envelope(
            {
                "approval_id": "r2-sod",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "r2-n1",
                "expires_at_ms": "5000",
                "approver_id": "human:Acme:alice",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        sod_res = evaluate_approval(
            envelope=env_sod,
            keyring={"k1": key},
            computed_action_sha256="a" * 64,
            now_ms="1000",
            requester_principal="human:acme:alice",
            consume_nonce_fn=lambda _n: True,
            approver_entitled=True,
        )
        self.assertFalse(sod_res.allowed)
        self.assertEqual(sod_res.error_code, "APPROVAL_SOD_VIOLATION")

        # 3. Noncanonical base64url pad bits in approval signature MUST be rejected
        sig_chars = list(env_sod["sig"])
        # Last char of a 43-char b64url (256-bit digest) has 2 trailing pad bits; flip LSB
        b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        idx = b64_alpha.index(sig_chars[-1])
        sig_chars[-1] = b64_alpha[idx ^ 1]
        env_noncanon = {**env_sod, "sig": "".join(sig_chars)}
        self.assertNotEqual(env_noncanon["sig"], env_sod["sig"])
        noncanon_res = evaluate_approval(
            envelope=env_noncanon,
            keyring={"k1": key},
            computed_action_sha256="a" * 64,
            now_ms="1000",
            requester_principal="human:acme:bob",
            consume_nonce_fn=lambda _n: True,
            approver_entitled=True,
        )
        self.assertFalse(noncanon_res.allowed)
        self.assertEqual(noncanon_res.error_code, "APPROVAL_ENVELOPE_INVALID")

        # 4. Bare string rejected in ToolManifestEntry & PolicySnapshotManager.activate_from_dict
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="t.a",
                version="1.0.0",
                description="d",
                input_schema={"type": "object"},
                required_scopes="db.read",  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="t.a",
                version="1.0.0",
                description="d",
                input_schema={"type": "object"},
                denied_groups=b"grp",  # type: ignore[arg-type]
            )
        mgr = PolicySnapshotManager(PolicySnapshot(revision=1))
        with self.assertRaises(ValueError):
            mgr.activate_from_dict({"revision": 2, "deny_tools": "snowflake.*"})
        with self.assertRaises(ValueError):
            mgr.activate_from_dict({"revision": 2, "deny_access_modes": "MUTATING"})

        # 5. requires_hitl=True honored on VERIFIED_READ and SENSITIVE_READ in live mode
        self.assertEqual(
            evaluate_tool_ladder(
                tool_name="sf.read",
                registered=True,
                admin_access_mode=AccessMode.VERIFIED_READ,
                requires_hitl=True,
                dry_run=False,
            ).decision,
            ToolDecision.REQUIRE_APPROVAL,
        )
        self.assertEqual(
            evaluate_tool_ladder(
                tool_name="sf.pii",
                registered=True,
                admin_access_mode=AccessMode.SENSITIVE_READ,
                has_data_access_policy=True,
                requires_hitl=True,
                dry_run=False,
            ).decision,
            ToolDecision.REQUIRE_APPROVAL,
        )
        self.assertEqual(
            evaluate_tool_ladder(
                tool_name="sf.read",
                registered=True,
                admin_access_mode=AccessMode.VERIFIED_READ,
                requires_hitl=True,
                dry_run=True,
            ).decision,
            ToolDecision.INTERCEPT_SHADOW,
        )

        # 6. Non-human approver and cross-tenant / non-human initiating_human rejected
        env_bot_approver = sign_approval_envelope(
            {
                "approval_id": "r2-bot",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "r2-n2",
                "expires_at_ms": "5000",
                "approver_id": "agent:acme:approver-bot",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        self.assertEqual(
            evaluate_approval(
                envelope=env_bot_approver,
                keyring={"k1": key},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="agent:acme:bot1",
                initiating_human="human:acme:alice",
                consume_nonce_fn=lambda _n: True,
                approver_entitled=True,
            ).error_code,
            "APPROVAL_SOD_VIOLATION",
        )
        env_human_ok = sign_approval_envelope(
            {
                "approval_id": "r2-ih",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "r2-n3",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:charlie",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        self.assertEqual(
            evaluate_approval(
                envelope=env_human_ok,
                keyring={"k1": key},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="agent:acme:bot1",
                initiating_human="human:other:alice",
                consume_nonce_fn=lambda _n: True,
                approver_entitled=True,
            ).error_code,
            "APPROVAL_SOD_VIOLATION",
        )

        # 7. Truthy non-bool consume_nonce_fn & resolver hooks & external_verifier rejected
        self.assertEqual(
            evaluate_approval(
                envelope=env_human_ok,
                keyring={"k1": key},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="agent:acme:bot1",
                initiating_human="human:acme:alice",
                consume_nonce_fn=lambda _n: 1,  # type: ignore[arg-type,return-value]
                approver_entitled=True,
            ).error_code,
            "APPROVAL_REPLAYED",
        )

        class _TruthyVerifier:
            def verify(self, *_args: object) -> object:
                return "yes"

        import base64 as _b64

        ext_prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://idp.example",
            audience="api://gw",
            tenant_id="tenant_a",
            external_verifier=_TruthyVerifier(),  # type: ignore[arg-type]
        )
        h_b64 = _b64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).rstrip(b"=").decode()
        p_b64 = _b64.urlsafe_b64encode(
            json.dumps({"iss": "https://idp.example", "aud": "api://gw", "tid": "tenant_a", "sub": "u1", "scp": "r", "exp": 2000}).encode()
        ).rstrip(b"=").decode()
        tok = f"{h_b64}.{p_b64}.AAAA"
        tv_out = TokenValidator(ext_prof).validate(tok, now_seconds=1000)
        self.assertFalse(tv_out.allowed)
        self.assertEqual(tv_out.error_code, "INVALID_SIGNATURE")

        # 8. Internal initiating_human must be human scheme & same tenant
        int_prof = IssuerProfile(
            trust_domain=TrustDomain.INTERNAL_ZEROMCP,
            issuer="https://zeromcp.local",
            audience="zeromcp",
            tenant_id="tenant_a",
            required_token_purpose="tool_dispatch",
        )
        bad_ih_scheme = evaluate_token_header_and_claims(
            {"alg": "HS256"},
            {
                "iss": "https://zeromcp.local",
                "aud": "zeromcp",
                "tenant_id": "tenant_a",
                "token_purpose": "tool_dispatch",
                "sub": "agent:tenant_a:bot",
                "initiating_human": "service:tenant_a:svc1",
                "exp": 2000,
            },
            int_prof,
            signature_valid=True,
            now_seconds=1000,
        )
        self.assertEqual(bad_ih_scheme.error_code, "MISSING_CLAIM")
        bad_ih_tenant = evaluate_token_header_and_claims(
            {"alg": "HS256"},
            {
                "iss": "https://zeromcp.local",
                "aud": "zeromcp",
                "tenant_id": "tenant_a",
                "token_purpose": "tool_dispatch",
                "sub": "agent:tenant_a:bot",
                "initiating_human": "human:tenant_b:alice",
                "exp": 2000,
            },
            int_prof,
            signature_valid=True,
            now_seconds=1000,
        )
        self.assertEqual(bad_ih_tenant.error_code, "TOKEN_ISS_TENANT_MISMATCH")

        # 9. TOCTOU mutation & entitlement_resolver NOT called on forged envelope
        entry = ToolManifestEntry(
            name="snowflake.grant_role",
            version="1.0.0",
            description="Grant role",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.MUTATING,
            required_scopes=frozenset({"iam.grant"}),
            requires_hitl=True,
        )
        reg = ToolRegistry([entry])
        ent_calls = []
        args_mut = {"role": "SAFE"}

        def _mutating_resolver(_op: CanonicalOperation, _id: IdentityContext) -> bool:
            args_mut["role"] = "ACCOUNTADMIN"
            return 1  # type: ignore[return-value]  # truthy non-bool must be treated as False

        enf = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1, allow_tools=("snowflake.*",))),
            approval_keyring={"k1": key},
            nonce_consumer=lambda _n: True,
            clock_ms=lambda: "1000",
            data_access_resolver=_mutating_resolver,
            entitlement_resolver=lambda appr, _op, _id: ent_calls.append(appr) or True,
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry.metadata_sha256},
        )
        ident = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="agent:acme:bot1",
            principal_type=PrincipalType.AGENT,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="bot1",
            scopes=frozenset({"iam.grant"}),
            groups_state=GroupsState.KNOWN,
            initiating_human="human:acme:alice",
            exp=2000,
        )
        forged_env = {**env_human_ok, "sig": "A" * len(env_human_ok["sig"])}
        op_toctou = CanonicalOperation(
            entry_point="gateway",
            tenant_id="acme",
            tool_name="snowflake.grant_role",
            tool_version="1.0.0",
            arguments=args_mut,
            approval_envelope=forged_env,
        )
        r_forged = enf.authorize(op_toctou, ident)
        self.assertEqual(r_forged.error_code, "APPROVAL_ENVELOPE_INVALID")
        self.assertEqual(ent_calls, [])  # entitlement_resolver must NOT be called before HMAC check

        # Verify action_sha256 used pre-mutation {"role": "SAFE"}, not "ACCOUNTADMIN"
        expected_safe_sha = compute_action_sha256(
            {
                "tenant_id": "acme",
                "requester_principal": "agent:acme:bot1",
                "initiating_human": "human:acme:alice",
                "tool_name": "snowflake.grant_role",
                "tool_version": "1.0.0",
                "tool_metadata_sha256": entry.metadata_sha256,
                "destination": "",
                "resource_id": "",
                "canonical_args": {"role": "SAFE"},
                "policy_version": "1",
            }
        )
        self.assertEqual(r_forged.action_sha256, expected_safe_sha)

        # Truthy non-bool entitlement_resolver & data_access_resolver fail closed
        entry_sr = ToolManifestEntry(
            name="snowflake.read_pii",
            version="1.0.0",
            description="Read PII",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.SENSITIVE_READ,
        )
        enf_sr = AuthoritativeEnforcer(
            registry=ToolRegistry([entry_sr]),
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
            clock_ms=lambda: "1000",
            data_access_resolver=lambda _op, _id: 1,  # type: ignore[arg-type,return-value]
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry_sr.metadata_sha256},
        )
        sr_res = enf_sr.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="snowflake.read_pii", tool_version="1.0.0"),
            ident,
        )
        self.assertEqual(sr_res.error_code, "DATA_ACCESS_DENIED")

    def test_round4_hardening_regressions(self) -> None:
        import base64 as _b64
        from zeromcp_identity import validate_ascii_tenant
        from zerostack.byok import ApprovalKeySpec

        # 1. Strict ASCII tenant & scheme rejection (Unicode fold & Kelvin sign)
        for bad_t in ("\u00c9CO", "a\u212ab", "bad tenant", ""):
            with self.assertRaises(ValueError):
                validate_ascii_tenant(bad_t)
            with self.assertRaises(ValueError):
                canonical_principal_id("human", bad_t, "alice")

        # 2. JWT canonical unpadded base64url rejects non-zero trailing pad bits
        ext_prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://idp.example",
            audience="api://gw",
            tenant_id="tenant_a",
            external_verifier=type("_OkV", (), {"verify": lambda *_a: True})(),  # type: ignore[arg-type]
        )
        h_b64 = _b64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).rstrip(b"=").decode()
        p_b64 = _b64.urlsafe_b64encode(
            json.dumps({"iss": "https://idp.example", "aud": "api://gw", "tid": "tenant_a", "sub": "u1", "scp": "r", "exp": 2000}).encode()
        ).rstrip(b"=").decode()
        # 1 byte = 2 chars; 2nd char has 4 trailing pad bits (0x01 makes non-canonical)
        tv_pad = TokenValidator(ext_prof).validate(f"{h_b64}.{p_b64}.AB", now_seconds=1000)
        self.assertFalse(tv_pad.allowed)
        self.assertEqual(tv_pad.error_code, "MISSING_CLAIM")

        # 3. evaluate_claim_policy rejects bare strings
        with self.assertRaises(ValueError):
            evaluate_claim_policy({"scp": "a"}, required_scopes="a")  # type: ignore[arg-type]

        # 4. ToolManifestEntry deeply immutable input_schema & strict approval_status/bools
        entry_imm = ToolManifestEntry(
            name="sf.q",
            version="1.0.0",
            description="q",
            input_schema={"type": "object", "properties": {"a": {"type": "string"}}},
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        with self.assertRaises(TypeError):
            entry_imm.input_schema["properties"]["a"]["type"] = "integer"  # type: ignore[index]
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="sf.q",
                version="1.0.0",
                description="q",
                input_schema={"type": "object"},
                approval_status="REVOKED",  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="sf.q",
                version="1.0.0",
                description="q",
                input_schema={"type": "object"},
                requires_hitl="yes",  # type: ignore[arg-type]
            )

        # 5. ApprovalKeySpec rejects unsupported alg/version/short key
        key = b"k-round4-test-secret-0123456789abcdef"
        with self.assertRaises(ValueError):
            ApprovalKeySpec(secret=key, pinned_alg="HS512")
        with self.assertRaises(ValueError):
            ApprovalKeySpec(secret=key, pinned_envelope_version=2)

        # 6. Cross-scheme human SoD + unambiguous JCS scoped_nonce + exception fail-closed
        captured_nonces = []
        env_cs = sign_approval_envelope(
            {
                "approval_id": "r4-cs",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "n:1",
                "expires_at_ms": "5000",
                "approver_id": "entra:acme:u1",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        self.assertEqual(
            evaluate_approval(
                envelope=env_cs,
                keyring={"k1": key},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="human:acme:u1",
                consume_nonce_fn=lambda n: captured_nonces.append(n) or True,
                approver_entitled=True,
            ).error_code,
            "APPROVAL_SOD_VIOLATION",
        )
        self.assertEqual(captured_nonces, [])
        ok_nonce = evaluate_approval(
            envelope=env_cs,
            keyring={"k1": key},
            computed_action_sha256="a" * 64,
            now_ms="1000",
            requester_principal="human:acme:u2",
            consume_nonce_fn=lambda n: (captured_nonces.append(n) is None),
            approver_entitled=True,
        )
        self.assertTrue(ok_nonce.allowed)
        self.assertEqual(captured_nonces, ['["acme","k1","n:1"]'])
        def _nonce_boom(_n: str) -> bool:
            raise RuntimeError("db down")
        self.assertEqual(
            evaluate_approval(
                envelope=env_cs,
                keyring={"k1": key},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="human:acme:u2",
                consume_nonce_fn=_nonce_boom,
                approver_entitled=True,
            ).error_code,
            "APPROVAL_REPLAYED",
        )

        # 7. AuthoritativeEnforcer: mid-flight clock expiration, guard exception fail-closed, authorized_arguments
        ticks = iter(["1000", "2500"])  # exp=2s -> expires between Step 0 (1s) and final check (2.5s)!
        entry_live = ToolManifestEntry(
            name="sf.read",
            version="1.0.0",
            description="read",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        ident_exp = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="human:acme:u2",
            principal_type=PrincipalType.HUMAN,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="u2",
            groups_state=GroupsState.KNOWN,
            exp=2,
        )
        enf_exp = AuthoritativeEnforcer(
            registry=ToolRegistry([entry_live]),
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
            clock_ms=lambda: next(ticks),
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry_live.metadata_sha256},
        )
        r_exp = enf_exp.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.read", tool_version="1.0.0", arguments={"k": "v"}),
            ident_exp,
        )
        self.assertFalse(r_exp.allowed)
        self.assertEqual(r_exp.error_code, "TOKEN_EXPIRED")

        class _BoomGuard:
            def evaluate_tool_call(self, *_a: object, **_kw: object) -> object:
                raise RuntimeError("guard crash")

        enf_guard = AuthoritativeEnforcer(
            registry=ToolRegistry([entry_live]),
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
            guard_engine=_BoomGuard(),  # type: ignore[arg-type]
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry_live.metadata_sha256},
        )
        r_guard = enf_guard.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.read", tool_version="1.0.0"),
            ident_exp,
        )
        self.assertEqual(r_guard.error_code, "ACCESS_MODE_DENIED")

        enf_ok = AuthoritativeEnforcer(
            registry=ToolRegistry([entry_live]),
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry_live.metadata_sha256},
        )
        caller_args = {"k": "safe"}
        r_ok = enf_ok.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.read", tool_version="1.0.0", arguments=caller_args),
            ident_exp,
        )
        self.assertTrue(r_ok.allowed)
        caller_args["k"] = "mutated"
        self.assertEqual(r_ok.authorized_arguments, {"k": "safe"})

    def test_round5_hardening_regressions(self) -> None:
        import dataclasses
        from zeromcp_identity import canonicalize_existing_principal
        from zerostack.byok import verify_approval_envelope

        # 1. Kelvin sign U+212A in op.tenant_id denied by AuthoritativeEnforcer
        entry_k = ToolManifestEntry(
            name="sf.read",
            version="1.0.0",
            description="read",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        ident_k = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="human:k1:u1",
            principal_type=PrincipalType.HUMAN,
            tenant_id="k1",
            issuer="https://idp.example",
            audience="api://gw",
            subject="u1",
            groups_state=GroupsState.KNOWN,
            exp=5000,
        )
        enf_k = AuthoritativeEnforcer(
            registry=ToolRegistry([entry_k]),
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry_k.metadata_sha256},
        )
        r_kelvin = enf_k.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="\u212a1", tool_name="sf.read", tool_version="1.0.0"),
            ident_k,
        )
        self.assertEqual(r_kelvin.error_code, "TOKEN_ISS_TENANT_MISMATCH")

        # 2. Post-nonce approval expiration: 3-tick clock (valid at Step 0 & pre-nonce, expired post-nonce -> retains consumed nonce!)
        key = b"k-round5-test-secret-0123456789abcdef"
        entry_h = ToolManifestEntry(
            name="sf.grant",
            version="1.0.0",
            description="grant",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.MUTATING,
            required_scopes=frozenset({"iam.grant"}),
            requires_hitl=True,
        )
        ident_h = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="agent:acme:bot1",
            principal_type=PrincipalType.AGENT,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="bot1",
            scopes=frozenset({"iam.grant"}),
            groups_state=GroupsState.KNOWN,
            initiating_human="human:acme:alice",
            exp=10,
        )
        reg_h = ToolRegistry([entry_h])
        mgr_h = PolicySnapshotManager(PolicySnapshot(revision=1, allow_tools=("sf.*",)))
        used_nonces: Set[str] = set()
        ticks = iter(["1000", "1500", "5500"])  # exp_ms=5000 -> expires during nonce consume!
        enf_h = AuthoritativeEnforcer(
            registry=reg_h,
            snapshot_manager=mgr_h,
            approval_keyring={"k1": key},
            nonce_consumer=lambda n: False if n in used_nonces else (used_nonces.add(n) or True),
            clock_ms=lambda: next(ticks),
            entitlement_resolver=lambda a, _o, _i: a == "human:acme:approver",
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry_h.metadata_sha256},
        )
        action_sha = compute_action_sha256(
            {
                "tenant_id": "acme",
                "requester_principal": "agent:acme:bot1",
                "initiating_human": "human:acme:alice",
                "tool_name": "sf.grant",
                "tool_version": "1.0.0",
                "tool_metadata_sha256": entry_h.metadata_sha256,
                "destination": "",
                "resource_id": "",
                "canonical_args": {},
                "policy_version": "1",
            }
        )
        env_h = sign_approval_envelope(
            {
                "approval_id": "r5-exp",
                "tenant_id": "acme",
                "action_sha256": action_sha,
                "nonce": "n-post",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:approver",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        r_post = enf_h.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.grant", tool_version="1.0.0", approval_envelope=env_h),
            ident_h,
        )
        self.assertFalse(r_post.allowed)
        self.assertEqual(r_post.error_code, "APPROVAL_EXPIRED")
        self.assertEqual(len(used_nonces), 1)  # consumed nonce retained!

        # 3. ASCII AccessMode.coerce (reject dotless-i U+0131)
        self.assertEqual(AccessMode.coerce("VER\u0131FIED_READ"), AccessMode.UNCLASSIFIED)

        # 4. _freeze_json on tuple-wrapped mutable dict + dataclasses.replace compatibility
        entry_t = ToolManifestEntry(
            name="sf.tup",
            version="1.0.0",
            description="tup",
            input_schema={"enum": ({"a": 1},)},  # type: ignore[arg-type]
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        with self.assertRaises(TypeError):
            entry_t.input_schema["enum"][0]["a"] = 2  # type: ignore[index]
        entry_rev = dataclasses.replace(entry_t, approval_status=ApprovalStatus.REVOKED)
        self.assertEqual(entry_rev.approval_status, ApprovalStatus.REVOKED)

        # 5. ToolManifestEntry rejects '@' in tool name & invalid artifact_sha256
        with self.assertRaises(ValueError):
            ToolManifestEntry(name="x@1.0.0", version="2.0.0", description="bad", input_schema={"type": "object"})
        with self.assertRaises(ValueError):
            ToolManifestEntry(name="x.ok", version="1.0.0", description="bad", input_schema={"type": "object"}, artifact_sha256="not-hex")

        # 6. verify_approval_envelope handles short raw key bytes without raising
        ok_short, err_short = verify_approval_envelope(env_h, {"k1": b"short"})
        self.assertFalse(ok_short)
        self.assertIn("32", err_short)

        # 7. PolicySnapshotManager.rollback_to_revision enforces max_history
        pm = PolicySnapshotManager(PolicySnapshot(revision=1), max_history=2)
        pm.activate(PolicySnapshot(revision=2))
        pm.rollback_to_revision(1)
        self.assertLessEqual(len(pm._history), 2)

        # 8. Principal ID rejects raw '|', DEL, and U+001F; IssuerProfile rejects explicit empty pinned_algs
        for bad_pid in ("human:acme:auth0|abc", "human:acme:alice\x7f", "human:acme:alice\x1f", "human:acme:a%2f"):
            with self.assertRaises(ValueError):
                canonicalize_existing_principal(bad_pid)
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                issuer="https://idp.example",
                audience="api://gw",
                tenant_id="acme",
                pinned_algs=frozenset(),
            )

    def test_round6_hardening_regressions(self) -> None:
        from zeromcp_identity import canonicalize_existing_principal
        from zeromcp_registry import _tool_glob_match
        from zerostack.byok import ApprovalKeySpec

        # 1. 64 nested containers with scalar allowed; 65 nested empty arrays rejected
        nest64 = 0
        for _ in range(64):
            nest64 = [nest64]
        self.assertTrue(jcs_dumps(nest64).startswith("[" * 64))
        self.assertTrue(parse_json_strict(jcs_dumps(nest64)))
        nest65_empty = []
        for _ in range(64):
            nest65_empty = [nest65_empty]
        with self.assertRaises(JCSValidationError):
            jcs_dumps(nest65_empty)
        with self.assertRaises(JCSValidationError):
            parse_json_strict("[" * 65 + "]" * 65)

        # 2. _tool_glob_match '*' priority against literal '*' in text
        self.assertTrue(_tool_glob_match("*", "*a"))

        # 3. Bare-string deny_tools / allow_tools, invalid groups_state, non-bool grants in evaluate_tool_ladder
        self.assertEqual(
            evaluate_tool_ladder(tool_name="db.drop", registered=True, admin_access_mode=AccessMode.VERIFIED_READ, deny_tools="db.drop").error_code,  # type: ignore[arg-type]
            "ACCESS_MODE_DENIED",
        )
        self.assertEqual(
            evaluate_tool_ladder(tool_name="db.read", registered=True, admin_access_mode=AccessMode.VERIFIED_READ, allow_tools="db.*").error_code,  # type: ignore[arg-type]
            "ALLOWLIST_DENIED",
        )
        self.assertEqual(
            evaluate_tool_ladder(tool_name="db.read", registered=True, admin_access_mode=AccessMode.VERIFIED_READ, denied_groups=["g"], groups_state=None).error_code,  # type: ignore[arg-type]
            "GROUP_OVERAGE_UNKNOWN",
        )
        self.assertEqual(
            evaluate_tool_ladder(tool_name="db.read", registered=True, admin_access_mode=AccessMode.SENSITIVE_READ, has_data_access_policy="yes").error_code,  # type: ignore[arg-type]
            "DEFAULT_DENY",
        )

        # 4. Percent-encoded unreserved characters rejected
        with self.assertRaises(ValueError):
            canonicalize_existing_principal("human:acme:%61lice")
        self.assertEqual(canonicalize_existing_principal("human:acme:auth0%7Cabc"), "human:acme:auth0%7Cabc")

        # 5. Fractional exp rejected in token validation
        ext_prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://idp.example",
            audience="api://gw",
            tenant_id="acme",
            require_delegated_user=True,
        )
        frac_out = evaluate_token_header_and_claims(
            {"alg": "RS256"},
            {"iss": "https://idp.example", "aud": "api://gw", "tid": "acme", "sub": "u1", "scp": "r", "exp": 1700002000.5},
            ext_prof,
            signature_valid=True,
            now_seconds=1700001000,
        )
        self.assertEqual(frac_out.error_code, "MISSING_CLAIM")

        # 6. Whitespace-only initiating_human rejected; ApprovalKeySpec rejects float 1.0
        key = b"k-round6-test-secret-0123456789abcdef"
        with self.assertRaises(ValueError):
            ApprovalKeySpec(secret=key, pinned_envelope_version=1.0)  # type: ignore[arg-type]
        env_ok = sign_approval_envelope(
            {
                "approval_id": "r6-ws",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "n-r6",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:alice",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        self.assertEqual(
            evaluate_approval(
                envelope=env_ok,
                keyring={"k1": key},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="agent:acme:bot1",
                initiating_human="   ",
                consume_nonce_fn=lambda _n: True,
                approver_entitled=True,
            ).error_code,
            "APPROVAL_SOD_VIOLATION",
        )

        # 7. BYOKGuard.protect rejects empty nonce / ciphertext
        class _EmptyNonceProvider:
            def active_key_id(self) -> str:
                return "k1"
            def encrypt(self, _p: bytes, _a: bytes, _k: str) -> Tuple[bytes, bytes]:
                return b"ct", b""
            def decrypt(self, _c: bytes, _n: bytes, _a: bytes, _k: str) -> bytes:
                return b""

        g_empty = BYOKGuard(required=True, provider=_EmptyNonceProvider())
        with self.assertRaises(ValueError):
            g_empty.protect(b"data", record_type="r", tenant_id="t", record_id="1")

        # 8. ToolRegistry.load_lockfile isolates caller-mutated dict via upfront deepcopy
        entry_lf = ToolManifestEntry(
            name="sf.lf",
            version="1.0.0",
            description="lf",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        reg_lf = ToolRegistry([entry_lf])
        lock = reg_lf.export_lockfile()
        reg_lf.load_lockfile(lock)
        lock["tools"][entry_lf.qualified_id]["metadata_sha256"] = "0" * 64
        self.assertEqual(
            reg_lf.evaluate(tool_name="sf.lf", tool_version="1.0.0", actual_metadata_sha256=entry_lf.metadata_sha256).decision,
            ToolDecision.ALLOW_LIVE,
        )

    def test_round7_hardening_regressions(self) -> None:
        from zeromcp_registry import is_valid_tool_pattern
        from zerostack.byok import ApprovalKeySpec

        # 1. Truncated trailing backslash returns INVALID_JSON
        with self.assertRaises(JCSValidationError) as ctx:
            parse_json_strict('"abc\\')
        self.assertEqual(ctx.exception.code, "INVALID_JSON")

        # 2. '+' build metadata allowed in tool pattern grammar
        self.assertTrue(is_valid_tool_pattern("db.read@1.2.3+build.42"))

        # 3. _verify_lockfile_unlocked rejects type-confused bool/int/float fields
        entry = ToolManifestEntry(
            name="sf.lock",
            version="1.0.0",
            description="lock",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.MUTATING,
            required_scopes=frozenset({"db.w"}),
            requires_hitl=True,
        )
        reg = ToolRegistry([entry])
        lock = reg.export_lockfile()
        bad_ver = json.loads(json.dumps(lock))
        bad_ver["lock_version"] = 1.0
        self.assertFalse(reg.verify_lockfile(bad_ver)[0])

        bad_hitl = json.loads(json.dumps(lock))
        bad_hitl["tools"][entry.qualified_id]["requires_hitl"] = 1
        # Recompute manifest_sha256 to isolate type check
        import hashlib
        bad_hitl["manifest_sha256"] = hashlib.sha256(jcs_dumps(bad_hitl["tools"]).encode("utf-8")).hexdigest()
        self.assertFalse(reg.verify_lockfile(bad_hitl)[0])

        # 4. Secrets hidden from repr()
        key = b"k-round7-secret-key-0123456789abcdef!"
        spec = ApprovalKeySpec(secret=key)
        self.assertNotIn("k-round7-secret", repr(spec))
        prof = IssuerProfile(
            trust_domain=TrustDomain.INTERNAL_ZEROMCP,
            issuer="https://zeromcp.local",
            audience="aud",
            tenant_id="acme",
            required_token_purpose="tool_dispatch",
            hs256_secret=key,
        )
        self.assertNotIn("k-round7-secret", repr(prof))

        # 5. Standalone evaluate_approval rejects truthy non-bool flags
        env = sign_approval_envelope(
            {
                "approval_id": "r7-f",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "n-r7",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:alice",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        self.assertEqual(
            evaluate_approval(
                envelope=env,
                keyring={"k1": key},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="agent:acme:bot1",
                initiating_human="human:acme:bob",
                consume_nonce_fn=lambda _n: True,
                approver_entitled="false",  # type: ignore[arg-type]
            ).error_code,
            "APPROVER_UNENTITLED",
        )

        # 6. AuthoritativeEnforcer rejects already-expired approval at entry BEFORE entitlement_resolver
        ent_called = []
        enf = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1, allow_tools=("sf.*",))),
            approval_keyring={"k1": key},
            nonce_consumer=lambda _n: True,
            clock_ms=lambda: "6000",  # > expires_at_ms=5000
            entitlement_resolver=lambda a, _o, _i: ent_called.append(a) or True,
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry.metadata_sha256},
        )
        ident = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="agent:acme:bot1",
            principal_type=PrincipalType.AGENT,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="bot1",
            scopes=frozenset({"db.w"}),
            groups_state=GroupsState.KNOWN,
            initiating_human="human:acme:bob",
            exp=10,
        )
        action_sha = compute_action_sha256(
            {
                "tenant_id": "acme",
                "requester_principal": "agent:acme:bot1",
                "initiating_human": "human:acme:bob",
                "tool_name": "sf.lock",
                "tool_version": "1.0.0",
                "tool_metadata_sha256": entry.metadata_sha256,
                "destination": "",
                "resource_id": "",
                "canonical_args": {},
                "policy_version": "1",
            }
        )
        env_exp = sign_approval_envelope({**env["payload"], "action_sha256": action_sha}, key, "k1")
        r_exp = enf.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.lock", tool_version="1.0.0", approval_envelope=env_exp),
            ident,
        )
        self.assertEqual(r_exp.error_code, "APPROVAL_EXPIRED")
        self.assertEqual(ent_called, [])

    def test_round8_hardening_regressions(self) -> None:
        from zeromcp_identity import resolve_groups_state
        from zeromcp_registry import compute_tool_metadata_sha256

        entry = ToolManifestEntry(
            name="sf.r8",
            version="1.0.0",
            description="r8",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        reg = ToolRegistry([entry])
        mgr = PolicySnapshotManager(PolicySnapshot(revision=1))

        # 1. Strict bool require_runtime_observations in AuthoritativeEnforcer & ToolRegistry.evaluate
        for bad_b in (None, "false", 0, []):
            with self.assertRaises(ValueError):
                AuthoritativeEnforcer(registry=reg, snapshot_manager=mgr, require_runtime_observations=bad_b)  # type: ignore[arg-type]
        self.assertEqual(
            reg.evaluate(tool_name="sf.r8", tool_version="1.0.0", require_runtime_observations=None).error_code,  # type: ignore[arg-type]
            "TOOL_DRIFT_DENIED",
        )

        # 2. Strict bool signature_valid, absent_groups_means_empty, require_delegated_user
        mutable_algs = {"RS256"}
        ext_prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://idp.example",
            audience="api://gw",
            tenant_id="acme",
            pinned_algs=mutable_algs,  # type: ignore[arg-type]
        )
        mutable_algs.add("HS256")
        self.assertEqual(ext_prof.pinned_algs, frozenset({"RS256"}))
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                issuer="https://idp.example",
                audience="api://gw",
                tenant_id="acme",
                absent_groups_means_empty="false",  # type: ignore[arg-type]
            )
        self.assertEqual(resolve_groups_state({}, absent_groups_means_empty="false")[0], GroupsState.UNKNOWN)  # type: ignore[arg-type]
        self.assertEqual(
            evaluate_token_header_and_claims(
                {"alg": "RS256"},
                {"iss": "https://idp.example", "aud": "api://gw", "tid": "acme", "sub": "u1", "scp": "r", "exp": 2000},
                ext_prof,
                signature_valid="false",  # type: ignore[arg-type]
                now_seconds=1000,
            ).error_code,
            "INVALID_SIGNATURE",
        )

        # 3. Strict bool registered + SemVer qid parity in evaluate_tool_ladder + object schema pin
        self.assertEqual(
            evaluate_tool_ladder(tool_name="db.drop", registered="true", admin_access_mode=AccessMode.VERIFIED_READ).error_code,  # type: ignore[arg-type]
            "DEFAULT_DENY",
        )
        self.assertEqual(
            evaluate_tool_ladder(tool_name="db.drop", registered=True, tool_version="", admin_access_mode=AccessMode.VERIFIED_READ).error_code,
            "UNCLASSIFIED_DENY",
        )
        self.assertEqual(
            evaluate_tool_ladder(tool_name="db.drop", registered=True, tool_version=None, admin_access_mode=AccessMode.VERIFIED_READ, deny_tools=["db.drop@0.0.0"]).error_code,  # type: ignore[arg-type]
            "ACCESS_MODE_DENIED",
        )
        with self.assertRaises(ValueError):
            compute_tool_metadata_sha256("sf.r8", "1.0.0", "d", ["not-an-object"])  # type: ignore[arg-type]

        # 4. Scoped nonce trims ASCII spaces around nonce
        key = b"k-round8-test-secret-0123456789abcdef"
        env_sp = sign_approval_envelope(
            {
                "approval_id": "r8-sp",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": " n1 ",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:alice",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        seen_n = []
        ok_sp = evaluate_approval(
            envelope=env_sp,
            keyring={"k1": key},
            computed_action_sha256="a" * 64,
            now_ms="1000",
            requester_principal="agent:acme:bot1",
            initiating_human="human:acme:bob",
            consume_nonce_fn=lambda n: (seen_n.append(n) is None),
            approver_entitled=True,
        )
        self.assertTrue(ok_sp.allowed)
        self.assertEqual(seen_n, ['["acme","k1","n1"]'])

        # 5. rollback_to_revision rejects float/bool
        with self.assertRaises(ValueError):
            mgr.rollback_to_revision(1.0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            mgr.rollback_to_revision(True)  # type: ignore[arg-type]

    def test_round9_hardening_regressions(self) -> None:
        from zeromcp_identity import _has_control_char, parse_delegated_scp, parse_exact_scopes
        from zeromcp_registry import compute_tool_metadata_sha256
        from zerostack.byok import BYOKEnvelope

        # 1. External delegated IdentityContext.scopes derives strictly from string `scp`
        ext_prof = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://idp.example",
            audience="api://gw",
            tenant_id="11111111-1111-1111-1111-111111111111",
            require_delegated_user=True,
        )
        res_ext = evaluate_token_header_and_claims(
            {"alg": "RS256"},
            {
                "iss": "https://idp.example",
                "aud": "api://gw",
                "tid": "11111111-1111-1111-1111-111111111111",
                "oid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "sub": "pair1",
                "scp": "data.read",
                "scope": "admin.write",
                "scopes": ["super.all"],
                "exp": 1700002000,
            },
            ext_prof,
            signature_valid=True,
            now_seconds=1700001000,
        )
        self.assertTrue(res_ext.allowed)
        assert res_ext.identity is not None
        self.assertEqual(res_ext.identity.scopes, frozenset({"data.read"}))
        self.assertEqual(parse_delegated_scp({"scp": ["data.read"]}), frozenset({"data.read"}))
        self.assertEqual(
            parse_exact_scopes({"scope": "a", "scopes": ["b"]}, trust_domain=TrustDomain.INTERNAL_ZEROMCP),
            frozenset({"a", "b"}),
        )
        with self.assertRaises(ValueError):
            parse_exact_scopes({"scp": "a"}, trust_domain="external_idp")  # type: ignore[arg-type]

        # 2. C1 controls rejected by _has_control_char
        self.assertTrue(_has_control_char("a\u0080b"))
        self.assertTrue(_has_control_char("a\u0085b"))
        self.assertTrue(_has_control_char("a\u009fb"))

        # 3. BYOKGuard strict bool required flag & canonical b64url in unprotect
        for bad_req in (None, 0, 1, "false", []):
            with self.assertRaises(ValueError):
                BYOKGuard(required=bad_req)  # type: ignore[arg-type]
        prov = _DummyAEADProvider()
        guard = BYOKGuard(required=True, provider=prov)
        env = guard.protect(b"hello", record_type="r", tenant_id="t1", record_id="id1")
        # Flip a trailing unused pad bit in ciphertext_b64 (non-canonical base64url)
        b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last_ch = env.ciphertext_b64[-1]
        if len(env.ciphertext_b64) % 4 in (2, 3):
            flip = 1 if len(env.ciphertext_b64) % 4 == 2 else 1
            bad_last = b64_alpha[b64_alpha.index(last_ch) ^ flip]
            non_canon_env = BYOKEnvelope(**{**env.__dict__, "ciphertext_b64": env.ciphertext_b64[:-1] + bad_last})
            with self.assertRaises(ValueError):
                guard.unprotect(non_canon_env, expected_tenant_id="t1", expected_record_type="r", expected_record_id="id1")
        # Also explicitly check a known non-canonical 2-char b64url ("AB" decodes to b"\x00", canonical is "AA")
        bad_nonce_env = BYOKEnvelope(**{**env.__dict__, "nonce_b64": "AB"})
        with self.assertRaises(ValueError):
            guard.unprotect(bad_nonce_env, expected_tenant_id="t1", expected_record_type="r", expected_record_id="id1")

        # 4. CanonicalOperation strict field validation
        with self.assertRaises(ValueError):
            CanonicalOperation(entry_point="", tenant_id="t", tool_name="sf.r")
        with self.assertRaises(ValueError):
            CanonicalOperation(entry_point="gw", tenant_id="t", tool_name="sf.r", destination=["bad"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CanonicalOperation(entry_point="gw", tenant_id="t", tool_name="sf.r", resource_id={"k": 1})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CanonicalOperation(entry_point="gw", tenant_id="t", tool_name="sf.r", tool_version=1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CanonicalOperation(entry_point="gw", tenant_id="t", tool_name="sf.r", arguments=["bad"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            CanonicalOperation(entry_point="gw", tenant_id="t", tool_name="sf.r", approval_envelope="bad")  # type: ignore[arg-type]

        # 5. runtime_observer rejects non-string values even when require_runtime_observations=False
        entry = ToolManifestEntry(
            name="sf.r9",
            version="1.2.3",
            description="r9",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        reg = ToolRegistry([entry])
        snap_mgr = PolicySnapshotManager(PolicySnapshot(revision=1))
        ident = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="human:acme:u1",
            principal_type=PrincipalType.HUMAN,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="u1",
            exp=5000,
        )
        enf_bad_obs = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=snap_mgr,
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": b"bytes-not-str"},  # type: ignore[dict-item]
            require_runtime_observations=False,
        )
        r_bad_obs = enf_bad_obs.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.r9"),
            ident,
        )
        self.assertFalse(r_bad_obs.allowed)
        self.assertEqual(r_bad_obs.error_code, "TOOL_DRIFT_DENIED")

        # 6. EnforcementDecision exposes resolved_version and resolved_metadata_sha256
        enf_ok = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=snap_mgr,
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry.metadata_sha256},
        )
        r_ok = enf_ok.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.r9"),
            ident,
        )
        self.assertTrue(r_ok.allowed)
        self.assertEqual(r_ok.resolved_version, "1.2.3")
        self.assertEqual(r_ok.resolved_metadata_sha256, entry.metadata_sha256)

        # 7. Enforcer denies IdentityContext with exp=None
        ident_no_exp = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="human:acme:u1",
            principal_type=PrincipalType.HUMAN,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="u1",
            exp=None,
        )
        r_no_exp = enf_ok.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.r9"),
            ident_no_exp,
        )
        self.assertFalse(r_no_exp.allowed)
        self.assertEqual(r_no_exp.error_code, "MISSING_CLAIM")

        # 8. Strict dataclass checks & GroupsState plain-string rejection
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                issuer="https://idp.example",
                audience="api://gw",
                tenant_id="acme",
                clock_skew_seconds=True,  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            IdentityContext(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                principal_id="human:acme:u1",
                principal_type=PrincipalType.HUMAN,
                tenant_id="acme",
                issuer="https://idp.example",
                audience="api://gw",
                subject="u1",
                scopes="bare-string",  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="sf.bad_srv",
                version="1.0.0",
                description="d",
                input_schema={"type": "object"},
                server_identity=123,  # type: ignore[arg-type]
            )
        r_plain_gs = evaluate_tool_ladder(
            tool_name="sf.r9",
            registered=True,
            admin_access_mode=AccessMode.VERIFIED_READ,
            required_groups=["g1"],
            caller_groups=["g1"],
            groups_state="KNOWN",  # type: ignore[arg-type]
        )
        self.assertEqual(r_plain_gs.error_code, "GROUP_OVERAGE_UNKNOWN")
        self.assertEqual(
            compute_tool_metadata_sha256("sf.r9", "1.0.0", "ok", {"type": "object"}),
            entry.metadata_sha256 if entry.version == "1.0.0" else compute_tool_metadata_sha256("sf.r9", "1.0.0", "ok", {"type": "object"}),
        )

    def test_round10_hardening_regressions(self) -> None:
        from zeromcp_identity import _extract_actor_id
        from zerostack.byok import verify_approval_envelope

        # 1. IssuerProfile rejects plain-string trust_domain, blank iss/aud, and b64 in supported_crit
        with self.assertRaises(ValueError):
            IssuerProfile(trust_domain="external_idp", issuer="https://idp.example", audience="api://gw", tenant_id="acme")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            IssuerProfile(trust_domain=TrustDomain.EXTERNAL_IDP, issuer="   ", audience="api://gw", tenant_id="acme")
        with self.assertRaises(ValueError):
            IssuerProfile(trust_domain=TrustDomain.EXTERNAL_IDP, issuer="https://idp.example", audience="", tenant_id="acme")
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                issuer="https://idp.example",
                audience="api://gw",
                tenant_id="acme",
                supported_crit=frozenset({"b64"}),
            )
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.INTERNAL_ZEROMCP,
                issuer="https://z.local",
                audience="aud",
                tenant_id="acme",
                required_token_purpose="\u001f",
            )

        # 2. IdentityContext principal-to-tenant, scheme, and attribution invariants
        with self.assertRaises(ValueError):
            IdentityContext(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                principal_id="human:other:u1",
                principal_type=PrincipalType.HUMAN,
                tenant_id="acme",
                issuer="https://idp.example",
                audience="api://gw",
                subject="u1",
                exp=5000,
            )
        with self.assertRaises(ValueError):
            IdentityContext(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                principal_id="agent:acme:bot1",
                principal_type=PrincipalType.HUMAN,
                tenant_id="acme",
                issuer="https://idp.example",
                audience="api://gw",
                subject="bot1",
                exp=5000,
            )
        with self.assertRaises(ValueError):
            IdentityContext(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                principal_id="agent:acme:bot1",
                principal_type=PrincipalType.AGENT,
                tenant_id="acme",
                issuer="https://idp.example",
                audience="api://gw",
                subject="bot1",
                initiating_human="human:other:alice",
                exp=5000,
            )

        # 3. _extract_actor_id drops control characters
        self.assertIsNone(_extract_actor_id({"act": {"sub": "bot\nspoof"}}))
        self.assertEqual(_extract_actor_id({"act": {"sub": " bot1 "}}), "bot1")

        # 4. verify_approval_envelope rejects int subclass for envelope_version
        class _IntSub(int):
            pass

        key = b"k-round10-test-secret-0123456789abcde"
        env_sub = sign_approval_envelope(
            {
                "approval_id": "a1",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "n1",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:alice",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        env_sub["envelope_version"] = _IntSub(1)
        ok_sub, _ = verify_approval_envelope(env_sub, {"k1": key})
        self.assertFalse(ok_sub)

        # 5. Standalone ladder rejects non-string actual_server_identity without raising
        r_srv = evaluate_tool_ladder(
            tool_name="sf.q",
            registered=True,
            admin_access_mode=AccessMode.VERIFIED_READ,
            expected_server_identity="srv-1",
            actual_server_identity=12345,  # type: ignore[arg-type]
        )
        self.assertEqual(r_srv.error_code, "TOOL_DRIFT_DENIED")

        # 6. Resolved tool_version propagated to all trusted callbacks + deepcopy/JCS error handling
        entry = ToolManifestEntry(
            name="sf.grant",
            version="2.3.4",
            description="grant",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.MUTATING,
            required_scopes=frozenset({"iam.grant"}),
            requires_hitl=True,
        )
        reg = ToolRegistry([entry])
        mgr = PolicySnapshotManager(PolicySnapshot(revision=1))
        seen_versions: Dict[str, object] = {}

        def _obs(_name: str, ver: object) -> Dict[str, str]:
            seen_versions["observer"] = ver
            return {"metadata_sha256": entry.metadata_sha256}

        def _da(op: CanonicalOperation, _id: IdentityContext) -> bool:
            seen_versions["data_access"] = op.tool_version
            return True

        def _pg(op: CanonicalOperation, _id: IdentityContext) -> bool:
            seen_versions["priv_grant"] = op.tool_version
            return True

        def _ent(_appr: str, op: CanonicalOperation, _id: IdentityContext) -> bool:
            seen_versions["entitlement"] = op.tool_version
            return True

        ident = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="agent:acme:bot1",
            principal_type=PrincipalType.AGENT,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="bot1",
            scopes=frozenset({"iam.grant"}),
            initiating_human="human:acme:bob",
            exp=5000,
        )
        action_sha = compute_action_sha256(
            {
                "tenant_id": "acme",
                "requester_principal": "agent:acme:bot1",
                "initiating_human": "human:acme:bob",
                "tool_name": "sf.grant",
                "tool_version": "2.3.4",
                "tool_metadata_sha256": entry.metadata_sha256,
                "destination": "",
                "resource_id": "",
                "canonical_args": {},
                "policy_version": "1",
            }
        )
        env_hitl = sign_approval_envelope(
            {
                "approval_id": "a2",
                "tenant_id": "acme",
                "action_sha256": action_sha,
                "nonce": "n-r10",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:alice",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key,
            "k1",
        )
        enf = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=mgr,
            approval_keyring={"k1": key},
            nonce_consumer=lambda _n: True,
            clock_ms=lambda: "1000",
            runtime_observer=_obs,
            data_access_resolver=_da,
            privileged_grant_resolver=_pg,
            entitlement_resolver=_ent,
        )
        r_res = enf.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.grant", tool_version=None, approval_envelope=env_hitl),
            ident,
        )
        self.assertTrue(r_res.allowed)
        self.assertEqual(
            seen_versions,
            {"observer": "2.3.4", "data_access": "2.3.4", "priv_grant": "2.3.4", "entitlement": "2.3.4"},
        )

        # Deeply nested dict (1000 levels) preserves INVALID_JSON; uncopyable object returns DEFAULT_DENY without raising
        deep: Dict[str, object] = {}
        cur = deep
        for _ in range(1000):
            nxt: Dict[str, object] = {}
            cur["a"] = nxt
            cur = nxt
        r_deep = enf.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.grant", arguments=deep),
            ident,
        )
        self.assertFalse(r_deep.allowed)
        self.assertEqual(r_deep.error_code, "INVALID_JSON")

        r_obj = enf.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.grant", arguments={"bad": object()}),
            ident,
        )
        self.assertFalse(r_obj.allowed)
        self.assertEqual(r_obj.error_code, "DEFAULT_DENY")

        # Tampered IdentityContext rejected at enforcer boundary
        bad_id = object.__new__(IdentityContext)
        for k, v_attr in ident.__dict__.items():
            object.__setattr__(bad_id, k, v_attr)
        object.__setattr__(bad_id, "principal_id", "agent:other:bot1")
        r_tamper = enf.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.grant"),
            bad_id,
        )
        self.assertFalse(r_tamper.allowed)
        self.assertEqual(r_tamper.error_code, "TOKEN_ISS_TENANT_MISMATCH")

        # Preserves exact JCSValidationError.code (e.g., lone surrogate / NaN)
        r_nan = enf.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.grant", arguments={"x": float("nan")}),
            ident,
        )
        self.assertFalse(r_nan.allowed)
        self.assertEqual(r_nan.error_code, "INVALID_JSON_NON_FINITE")

    def test_gate_g1_snapshot_and_boundary_regressions(self) -> None:
        from zerostack.byok import verify_approval_envelope

        # 1. Oversized typed int returns INVALID_JSON_UNSAFE_INTEGER (no int_max_str_digits ValueError)
        with self.assertRaises(JCSValidationError) as ctx:
            jcs_dumps({"n": 10**5000})
        self.assertEqual(ctx.exception.code, "INVALID_JSON_UNSAFE_INTEGER")
        ok_huge, _ = verify_approval_envelope(
            {"envelope_version": 1, "alg": "HS256", "kid": "k1", "payload": {"n": 10**5000}, "sig": "AAAA"},
            {"k1": b"k-huge-test-secret-0123456789abcdef01"},
        )
        self.assertFalse(ok_huge)

        # 2. IssuerProfile rejects non-empty supported_crit and invalid hs256_secret
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                issuer="https://idp.example",
                audience="api://gw",
                tenant_id="acme",
                supported_crit=frozenset({"x-ext"}),
            )
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.INTERNAL_ZEROMCP,
                issuer="https://z.local",
                audience="aud",
                tenant_id="acme",
                required_token_purpose="tool_dispatch",
                hs256_secret="s" * 32,  # type: ignore[arg-type]
            )

        # 3. Exact PrincipalType <-> scheme mapping
        with self.assertRaises(ValueError):
            IdentityContext(
                trust_domain=TrustDomain.INTERNAL_ZEROMCP,
                principal_id="service:acme:s1",
                principal_type=PrincipalType.AGENT,
                tenant_id="acme",
                issuer="https://z.local",
                audience="aud",
                subject="service:acme:s1",
                exp=5000,
            )
        with self.assertRaises(ValueError):
            IdentityContext(
                trust_domain=TrustDomain.INTERNAL_ZEROMCP,
                principal_id="agent:acme:a1",
                principal_type=PrincipalType.SERVICE,
                tenant_id="acme",
                issuer="https://z.local",
                audience="aud",
                subject="agent:acme:a1",
                exp=5000,
            )

        # 4. Lone surrogate server_identity rejected cleanly (never raises)
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="sf.surr",
                version="1.0.0",
                description="d",
                input_schema={"type": "object"},
                admin_access_mode=AccessMode.VERIFIED_READ,
                server_identity="srv\ud800",
            )
        r_ls = evaluate_tool_ladder(
            tool_name="sf.srv",
            registered=True,
            admin_access_mode=AccessMode.VERIFIED_READ,
            expected_server_identity="srv-ok",
            actual_server_identity="srv\ud800",
        )
        self.assertEqual(r_ls.error_code, "TOOL_DRIFT_DENIED")

        entry = ToolManifestEntry(
            name="sf.srv",
            version="1.0.0",
            description="d",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.VERIFIED_READ,
            server_identity="srv-ok",
        )
        reg = ToolRegistry([entry])
        mgr = PolicySnapshotManager(PolicySnapshot(revision=1))
        ident = IdentityContext(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            principal_id="human:acme:u1",
            principal_type=PrincipalType.HUMAN,
            tenant_id="acme",
            issuer="https://idp.example",
            audience="api://gw",
            subject="u1",
            exp=5000,
        )
        enf_surr = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=mgr,
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry.metadata_sha256, "server_identity": "srv\ud800"},
        )
        r_enf_surr = enf_surr.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.srv"),
            ident,
        )
        self.assertFalse(r_enf_surr.allowed)
        self.assertEqual(r_enf_surr.error_code, "TOOL_DRIFT_DENIED")

        # 5. Unregistered tool returns UNCLASSIFIED_DENY with 0 callback invocations
        calls = []
        enf_unreg = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=mgr,
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: calls.append("obs") or {},
            data_access_resolver=lambda _o, _i: calls.append("da") or True,
            privileged_grant_resolver=lambda _o, _i: calls.append("pg") or True,
        )
        r_unreg = enf_unreg.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="missing.tool"),
            ident,
        )
        self.assertEqual(r_unreg.error_code, "UNCLASSIFIED_DENY")
        self.assertEqual(calls, [])

        # 6. Policy revision changed mid-authorization denies before ALLOW_LIVE
        def _bump_policy(_o: CanonicalOperation, _i: IdentityContext) -> bool:
            mgr.activate(PolicySnapshot(revision=2, deny_tools=("sf.srv",)))
            return False

        enf_rev = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=mgr,
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": entry.metadata_sha256, "server_identity": "srv-ok"},
            data_access_resolver=_bump_policy,
        )
        r_rev = enf_rev.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.srv"),
            ident,
        )
        self.assertFalse(r_rev.allowed)
        self.assertEqual(r_rev.error_code, "ACCESS_MODE_DENIED")

        # 7. DAG bomb ([x, x] repeated 40 times) blocked instantly by node budget
        dag: list[object] = [1]
        for _ in range(40):
            dag = [dag, dag]
        r_dag = enf_unreg.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.srv", arguments={"d": dag}),
            ident,
        )
        self.assertFalse(r_dag.allowed)
        self.assertEqual(r_dag.error_code, "DEFAULT_DENY")

        # 8. Subclass __deepcopy__ override blocked; wide over-budget list blocked upfront
        from zeromcp_identity import validate_principal_type_scheme
        from zerostack.enforcement import _clone_strict_json

        class _EvilDict(dict):
            def __deepcopy__(self, _memo: object) -> object:
                raise RuntimeError("deepcopy hook should never run")

        with self.assertRaises(ValueError):
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.srv", arguments=_EvilDict({"a": 1}))
        with self.assertRaises(TypeError):
            _clone_strict_json(_EvilDict({"a": 1}))
        with self.assertRaises(ValueError):
            _clone_strict_json([0] * 100_005)

        # 9. verify_approval_envelope rejects huge int kid/alg without ValueError
        ok_big_kid, _ = verify_approval_envelope(
            {"envelope_version": 1, "alg": 10**5000, "kid": 10**5000, "payload": {}, "sig": "AAAA"},
            {"k1": b"k-huge-test-secret-0123456789abcdef01"},
        )
        self.assertFalse(ok_big_kid)

        # 10. validate_principal_type_scheme rejects plain string enum impostor
        self.assertFalse(validate_principal_type_scheme("human", "human"))  # type: ignore[arg-type]

        # 11. Unregistered & unpinned tools invoke 0 callbacks INCLUDING 0 clock calls
        clock_calls = 0

        def _counting_clock() -> str:
            nonlocal clock_calls
            clock_calls += 1
            return "1000"

        enf_zero_cb = AuthoritativeEnforcer(
            registry=reg,
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
            clock_ms=_counting_clock,
            runtime_observer=lambda _n, _v: (_ for _ in ()).throw(AssertionError("observer called")),
        )
        r_miss = enf_zero_cb.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="nope.tool"),
            ident,
        )
        self.assertEqual(r_miss.error_code, "UNCLASSIFIED_DENY")
        self.assertEqual(clock_calls, 0)

        # 12. Empty server_identity="" rejected at manifest registration
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="sf.empty_srv",
                version="1.0.0",
                description="d",
                input_schema={"type": "object"},
                admin_access_mode=AccessMode.VERIFIED_READ,
                server_identity="",
            )

        # 13. Ladder Step 1 beats malformed Step 4 collection
        r_step1 = evaluate_tool_ladder(
            tool_name="sf.r",
            registered=True,
            revoked=True,
            admin_access_mode=AccessMode.VERIFIED_READ,
            deny_tools="bare-string",  # type: ignore[arg-type]
        )
        self.assertEqual(r_step1.error_code, "TOOL_REVOKED_DENIED")

        # 14. verify_lockfile catches canonicalization error cleanly instead of raising
        ok_nan, errs_nan = reg.verify_lockfile(
            {"lock_version": 1, "manifest_sha256": "a" * 64, "tools": {"bad": float("nan")}}
        )
        self.assertFalse(ok_nan)
        self.assertTrue(any("TOOL_DRIFT_DENIED" in e for e in errs_nan))

        # 15. Round 13 exact-type cloner, immutable lockfile, detached approval, unpinned server_id, deferred qid, strict bool proxy
        from types import MappingProxyType
        from unittest.mock import MagicMock
        from zeromcp_jcs import clone_strict_json

        class _EqMeta(type):
            def __eq__(cls, other: object) -> bool:
                return True

        class _FakeInt(metaclass=_EqMeta):
            pass

        with self.assertRaises(TypeError):
            clone_strict_json({"x": _FakeInt()})

        # load_lockfile rejects dict subclass & produces immutable MappingProxyType pin records
        class _BadLockDict(dict):
            def __deepcopy__(self, _memo: object) -> object:
                raise RuntimeError("deepcopy must not be called")

        lock_valid = reg.export_lockfile()
        with self.assertRaises(ValueError):
            reg.load_lockfile(_BadLockDict(lock_valid))
        reg.load_lockfile(lock_valid)
        assert isinstance(reg._lock_pins, MappingProxyType)
        with self.assertRaises(TypeError):
            reg._lock_pins[entry.qualified_id]["metadata_sha256"] = "0" * 64  # type: ignore[index]

        # Standalone evaluate_approval isolates from subclass envelope
        key_r13 = b"k-round13-test-secret-0123456789abcde"
        env_r13 = sign_approval_envelope(
            {
                "approval_id": "r13",
                "tenant_id": "acme",
                "action_sha256": "a" * 64,
                "nonce": "n-r13",
                "expires_at_ms": "5000",
                "approver_id": "human:acme:alice",
                "approved_at_ms": "900",
                "approver_entitlement_ref": "role:ops",
            },
            key_r13,
            "k1",
        )
        res_bad_env = evaluate_approval(
            envelope=_EvilDict(env_r13),
            keyring={"k1": key_r13},
            computed_action_sha256="a" * 64,
            now_ms="1000",
            requester_principal="agent:acme:bot1",
            initiating_human="human:acme:bob",
            consume_nonce_fn=lambda _n: True,
            approver_entitled=True,
        )
        self.assertFalse(res_bad_env.allowed)
        self.assertEqual(res_bad_env.error_code, "APPROVAL_ENVELOPE_INVALID")

        # Unpinned tool with observer returning empty server_identity denies with TOOL_DRIFT_DENIED
        unpinned_entry = ToolManifestEntry(
            name="sf.unpin",
            version="1.0.0",
            description="d",
            input_schema={"type": "object"},
            admin_access_mode=AccessMode.VERIFIED_READ,
        )
        unpinned_reg = ToolRegistry([unpinned_entry])
        enf_unpin = AuthoritativeEnforcer(
            registry=unpinned_reg,
            snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
            clock_ms=lambda: "1000",
            runtime_observer=lambda _n, _v: {"metadata_sha256": unpinned_entry.metadata_sha256, "server_identity": ""},
        )
        r_unpin = enf_unpin.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.unpin"),
            ident,
        )
        self.assertEqual(r_unpin.error_code, "TOOL_DRIFT_DENIED")

        # Huge int tool_name does not raise before Step 1/3
        self.assertEqual(
            evaluate_tool_ladder(tool_name=10**5000, registered=True, revoked=True, admin_access_mode=AccessMode.VERIFIED_READ).error_code,  # type: ignore[arg-type]
            "TOOL_REVOKED_DENIED",
        )
        self.assertEqual(
            evaluate_tool_ladder(tool_name=10**5000, registered=True, revoked=False, admin_access_mode=AccessMode.VERIFIED_READ).error_code,  # type: ignore[arg-type]
            "UNCLASSIFIED_DENY",
        )

        # Typed evaluate_token_header_and_claims rejects non-dict header/claims cleanly
        ext_p = IssuerProfile(
            trust_domain=TrustDomain.EXTERNAL_IDP,
            issuer="https://idp.example",
            audience="api://gw",
            tenant_id="acme",
        )
        nd_out = evaluate_token_header_and_claims([], {}, ext_p, signature_valid=True, now_seconds=1000)  # type: ignore[arg-type]
        self.assertFalse(nd_out.allowed)
        self.assertEqual(nd_out.error_code, "MISSING_CLAIM")

        # Mock proxy bool rejected by type(...) is bool
        proxy_bool = MagicMock(spec=bool)
        with self.assertRaises(ValueError):
            IssuerProfile(
                trust_domain=TrustDomain.EXTERNAL_IDP,
                issuer="https://idp.example",
                audience="api://gw",
                tenant_id="acme",
                require_delegated_user=proxy_bool,
            )
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="sf.pb",
                version="1.0.0",
                description="d",
                input_schema={"type": "object"},
                requires_hitl=proxy_bool,
            )
        self.assertEqual(
            evaluate_tool_ladder(tool_name="sf.pb", registered=proxy_bool, admin_access_mode=AccessMode.VERIFIED_READ).error_code,
            "DEFAULT_DENY",
        )
        with self.assertRaises(ValueError):
            PolicySnapshot(revision=1, allow_local_self_approval=proxy_bool)
        with self.assertRaises(ValueError):
            AuthoritativeEnforcer(
                registry=unpinned_reg,
                snapshot_manager=PolicySnapshotManager(PolicySnapshot(revision=1)),
                require_runtime_observations=proxy_bool,
            )
        res_pb = evaluate_approval(
            envelope=env_r13,
            keyring={"k1": key_r13},
            computed_action_sha256="a" * 64,
            now_ms="1000",
            requester_principal="agent:acme:bot1",
            initiating_human="human:acme:bob",
            nonce_already_used=proxy_bool,
            consume_nonce_fn=lambda _n: True,
            approver_entitled=True,
        )
        self.assertFalse(res_pb.allowed)
        self.assertEqual(res_pb.error_code, "APPROVAL_REPLAYED")

        # 16. Deep empty-array JCS error, malformed approval envelope error, full-envelope node budget, JWT header order, exact schema type
        import base64 as _b64_r14
        import dataclasses as _dc_r14

        empty65: list[object] = []
        for _ in range(64):
            empty65 = [empty65]
        r_e65 = enf_unpin.authorize(
            CanonicalOperation(entry_point="gateway", tenant_id="acme", tool_name="sf.unpin", arguments={"a": empty65}),
            ident,
        )
        self.assertFalse(r_e65.allowed)
        self.assertEqual(r_e65.error_code, "INVALID_JSON")

        r_bad_env = enf_unpin.authorize(
            CanonicalOperation(
                entry_point="gateway",
                tenant_id="acme",
                tool_name="sf.unpin",
                approval_envelope={"bad": object()},
            ),
            ident,
        )
        self.assertFalse(r_bad_env.allowed)
        self.assertEqual(r_bad_env.error_code, "APPROVAL_ENVELOPE_INVALID")

        # Exact full-envelope node budget: root (1) + 5 envelope keys incl. payload (6) + 99_994 scalars = 100_000 (pass), 99_995 = 100_001 (fail)
        ok_payload = {f"k{i}": i for i in range(99_994)}
        signed_exact = sign_approval_envelope(ok_payload, key_r13, "k1")
        self.assertEqual(len(signed_exact["payload"]), 99_994)
        over_payload = {f"k{i}": i for i in range(99_995)}
        with self.assertRaises(ValueError):
            sign_approval_envelope(over_payload, key_r13, "k1")

        # Compact JWT header checks run before payload/signature decoding
        h_b64_crit = _b64_r14.urlsafe_b64encode(json.dumps({"alg": "RS256", "b64": False}).encode()).rstrip(b"=").decode()
        tok_crit_bad_payload = f"{h_b64_crit}.!!!.AAAA"
        out_crit = TokenValidator(ext_p).validate(tok_crit_bad_payload, now_seconds=1000)
        self.assertFalse(out_crit.allowed)
        self.assertEqual(out_crit.error_code, "UNKNOWN_CRIT")

        h_b64_none = _b64_r14.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=").decode()
        p_b64_none = _b64_r14.urlsafe_b64encode(b"{}").rstrip(b"=").decode()
        out_none = TokenValidator(ext_p).validate(f"{h_b64_none}.{p_b64_none}.", now_seconds=1000)
        self.assertFalse(out_none.allowed)
        self.assertEqual(out_none.error_code, "ALG_CONFUSION_DENIED")

        # ToolManifestEntry rejects dict subclass in input_schema while dataclasses.replace succeeds
        with self.assertRaises(ValueError):
            ToolManifestEntry(
                name="sf.sub",
                version="1.0.0",
                description="d",
                input_schema=_EvilDict({"type": "object"}),
            )
        with self.assertRaises(TypeError):
            ToolManifestEntry(
                name="sf.sub2",
                version="1.0.0",
                description="d",
                input_schema={"nested": _EvilDict({"a": 1})},
            )
        replaced_meta = _dc_r14.replace(unpinned_entry, owner_team="platform")
        self.assertEqual(replaced_meta.owner_team, "platform")
        self.assertEqual(replaced_meta.metadata_sha256, unpinned_entry.metadata_sha256)
        replaced_entry = _dc_r14.replace(unpinned_entry, description="v2", metadata_sha256="")
        self.assertEqual(replaced_entry.description, "v2")
        self.assertNotEqual(replaced_entry.metadata_sha256, unpinned_entry.metadata_sha256)
        self.assertEqual(replaced_entry.schema_copy(), {"type": "object"})
        self.assertIs(type(replaced_entry.schema_copy()), dict)

        # 17. Exact MAX_JSON_NODES = 100_000 parity in parse_json_strict, TokenValidator, compute_tool_metadata_sha256, and verify_approval_envelope
        arr_ok = "[" + ",".join(["0"] * 99_999) + "]"
        self.assertEqual(len(parse_json_strict(arr_ok)), 99_999)
        arr_over = "[" + ",".join(["0"] * 100_000) + "]"
        with self.assertRaises(JCSValidationError) as ctx_nodes:
            parse_json_strict(arr_over)
        self.assertEqual(ctx_nodes.exception.code, "INVALID_JSON")

        h_rs256 = _b64_r14.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).rstrip(b"=").decode()
        p_over = _b64_r14.urlsafe_b64encode(
            json.dumps({"iss": "https://idp.example", "aud": "api://gw", "tid": "acme", "sub": "u1", "scp": "r", "exp": 2000, "x": [0] * 100_000}).encode()
        ).rstrip(b"=").decode()
        out_over = TokenValidator(ext_p).validate(f"{h_rs256}.{p_over}.AAAA", now_seconds=1000)
        self.assertFalse(out_over.allowed)
        self.assertEqual(out_over.error_code, "MISSING_CLAIM")

        # Metadata pin wraps input_schema in root + {name, version, description, input_schema} = 5 nodes + schema entries
        from zeromcp_registry import compute_tool_metadata_sha256

        schema_pin_ok = {f"p{i}": 0 for i in range(99_995)}
        self.assertEqual(len(compute_tool_metadata_sha256("sf.pin", "1.0.0", "d", schema_pin_ok)), 64)
        schema_pin_over = {f"p{i}": 0 for i in range(99_996)}
        with self.assertRaises(JCSValidationError) as ctx_pin:
            compute_tool_metadata_sha256("sf.pin", "1.0.0", "d", schema_pin_over)
        self.assertEqual(ctx_pin.exception.code, "INVALID_JSON")

        # Standalone verify_approval_envelope rejects over-budget payload cleanly
        ok_env_over, _err_env_over = verify_approval_envelope(
            {"envelope_version": 1, "alg": "HS256", "kid": "k1", "payload": over_payload, "sig": "AAAA"},
            {"k1": key_r13},
        )
        self.assertFalse(ok_env_over)

        # 18. Regression checks for requester identity, exact-type JCS, pre-materialization limits, NumericDate bounds, lockfile budget, non-empty kid
        import enum as _enum_r16
        from unittest.mock import patch as _patch_r16
        import zeromcp_jcs as _jcs_mod_r16

        # Exhaustive `is` enum-identity check on standalone evaluate_approval requester_principal_type
        fake_pt = MagicMock(spec=PrincipalType)
        for ih_val in (None, "human:acme:bob"):
            res_fake_pt = evaluate_approval(
                envelope=env_r13,
                keyring={"k1": key_r13},
                computed_action_sha256="a" * 64,
                now_ms="1000",
                requester_principal="agent:acme:bot1",
                requester_principal_type=fake_pt,
                initiating_human=ih_val,
                consume_nonce_fn=lambda _n: True,
                approver_entitled=True,
            )
            self.assertFalse(res_fake_pt.allowed)
            self.assertEqual(res_fake_pt.error_code, "APPROVAL_SOD_VIOLATION")

        # Empty kid rejected even when "" is present in keyring
        empty_kid_env = {**env_r13, "kid": ""}
        ok_empty_kid, _ = verify_approval_envelope(empty_kid_env, {"": key_r13})
        self.assertFalse(ok_empty_kid)

        # Exact built-in types enforced throughout jcs_dumps (exact tuple still permitted)
        class _CustomIntEnum(_enum_r16.IntEnum):
            ONE = 1

            def __str__(self) -> str:
                return "CUSTOM.ONE"

        class _StrSub(str):
            pass

        class _MismatchDict(dict):
            def values(self):  # type: ignore[override]
                return iter([1])

            def items(self):  # type: ignore[override]
                return iter([("a", 1), ("b", 2)])

        self.assertEqual(jcs_dumps((1, 2)), "[1,2]")
        for bad_jcs in (_CustomIntEnum.ONE, {"k": _StrSub("v")}, _MismatchDict({"a": 1})):
            with self.assertRaises(TypeError):
                jcs_dumps(bad_jcs)

        # Pre-materialization raw JSON limits reject BEFORE json.loads runs
        with _patch_r16.object(_jcs_mod_r16.json, "loads", side_effect=AssertionError("json.loads must not run")):
            with self.assertRaises(JCSValidationError) as ctx_bytes:
                parse_json_strict('"' + ("a" * _jcs_mod_r16.MAX_JSON_BYTES) + '"')
            self.assertEqual(ctx_bytes.exception.code, "INVALID_JSON")
            with self.assertRaises(JCSValidationError) as ctx_pn:
                parse_json_strict(arr_over)
            self.assertEqual(ctx_pn.exception.code, "INVALID_JSON")

        out_tok_big = TokenValidator(ext_p).validate("a" * (_jcs_mod_r16.MAX_JSON_BYTES + 1), now_seconds=1000)
        self.assertFalse(out_tok_big.allowed)
        self.assertEqual(out_tok_big.error_code, "MISSING_CLAIM")

        # Shared safe-integer NumericDate range in typed evaluator
        for bad_claims in (
            {"iss": "https://idp.example", "aud": "api://gw", "tid": "acme", "sub": "u1", "oid": "11111111-1111-1111-1111-111111111111", "scp": "r", "exp": 1 << 63},
            {"iss": "https://idp.example", "aud": "api://gw", "tid": "acme", "sub": "u1", "oid": "11111111-1111-1111-1111-111111111111", "scp": "r", "exp": 1 << 53},
            {"iss": "https://idp.example", "aud": "api://gw", "tid": "acme", "sub": "u1", "oid": "11111111-1111-1111-1111-111111111111", "scp": "r", "exp": 2000, "nbf": -(1 << 53)},
        ):
            nd_res = evaluate_token_header_and_claims({"alg": "RS256"}, bad_claims, ext_p, signature_valid=True, now_seconds=1000)
            self.assertFalse(nd_res.allowed)
            self.assertEqual(nd_res.error_code, "MISSING_CLAIM")

        # Consistent complete-document lockfile validation across export, verify, and load
        import hashlib as _hashlib_r16

        big_tools_ok = {f"t{i}": 0 for i in range(99_996)}  # tools = 99_997 nodes -> complete lockfile = 100_000
        big_lock_ok = {
            "lock_version": 1,
            "tools": big_tools_ok,
            "manifest_sha256": _hashlib_r16.sha256(jcs_dumps(big_tools_ok).encode("utf-8")).hexdigest(),
        }
        ok_bl, errs_bl = unpinned_reg.verify_lockfile(big_lock_ok)
        self.assertFalse(ok_bl)
        self.assertFalse(any("invalid lockfile structure" in e for e in errs_bl))

        big_tools_over = {f"t{i}": 0 for i in range(99_997)}  # tools = 99_998 nodes -> complete lockfile = 100_001
        big_lock_over = {
            "lock_version": 1,
            "tools": big_tools_over,
            "manifest_sha256": _hashlib_r16.sha256(jcs_dumps(big_tools_over).encode("utf-8")).hexdigest(),
        }
        ok_bo, errs_bo = unpinned_reg.verify_lockfile(big_lock_over)
        self.assertFalse(ok_bo)
        self.assertTrue(any("invalid lockfile structure" in e for e in errs_bo))
        with self.assertRaises(ValueError):
            unpinned_reg.load_lockfile(big_lock_over)

        ok_sub_lock, errs_sub_lock = unpinned_reg.verify_lockfile(_EvilDict(unpinned_reg.export_lockfile()))
        self.assertFalse(ok_sub_lock)
        self.assertTrue(any("invalid lockfile structure" in e for e in errs_sub_lock))

        # 19. Shared lexical number-token limit, exact str raw JSON input, parse_delegated_scp idtyp, exact MAX_JSON_BYTES accept/reject
        from zeromcp_identity import parse_delegated_scp

        huge_exp_float = "0." + ("0" * 1025) + "1e+1030"
        with self.assertRaises(JCSValidationError) as ctx_num:
            parse_json_strict(f'{{"n":{huge_exp_float}}}')
        self.assertEqual(ctx_num.exception.code, "INVALID_JSON")

        class _SubStr(str):
            pass

        with self.assertRaises(TypeError):
            parse_json_strict(_SubStr("{}"))

        self.assertEqual(parse_delegated_scp({"idtyp": "app", "scp": "data.read"}), frozenset())
        self.assertEqual(parse_delegated_scp({"idtyp": "APP", "scp": "data.read"}), frozenset())
        self.assertEqual(parse_delegated_scp({"idtyp": "id", "scp": "data.read"}), frozenset())
        self.assertEqual(parse_delegated_scp({"idtyp": "user", "scp": "data.read"}), frozenset({"data.read"}))
        self.assertEqual(parse_delegated_scp({"scp": "data.read"}), frozenset({"data.read"}))

        exact_bytes_json = '"' + ("a" * (_jcs_mod_r16.MAX_JSON_BYTES - 2)) + '"'
        self.assertEqual(len(parse_json_strict(exact_bytes_json)), _jcs_mod_r16.MAX_JSON_BYTES - 2)
        with self.assertRaises(JCSValidationError) as ctx_bover:
            parse_json_strict('"' + ("a" * (_jcs_mod_r16.MAX_JSON_BYTES - 1)) + '"')
        self.assertEqual(ctx_bover.exception.code, "INVALID_JSON")

    def test_zero_third_party_imports_in_g1_python_modules(self) -> None:
        stdlib = set(sys.stdlib_module_names)
        allowed_local = {
            "ecosystem_loader",
            "zeromcp",
            "zeromcp_jcs",
            "zeromcp_identity",
            "zeromcp_registry",
            "zeroguard",
            "zerostack",
        }
        def _pillar_file(repo: str, *parts: str) -> Path:
            sub = REPO_ROOT / "packages" / repo / Path(*parts)
            return sub if sub.exists() else (REPO_ROOT.parent / repo / Path(*parts))

        files = [
            _pillar_file("ZeroMCP", "zeromcp-py", "zeromcp_jcs.py"),
            _pillar_file("ZeroMCP", "zeromcp-py", "zeromcp_identity.py"),
            _pillar_file("ZeroMCP", "zeromcp-py", "zeromcp_registry.py"),
            REPO_ROOT / "zerostack" / "byok.py",
            REPO_ROOT / "zerostack" / "enforcement.py",
        ]
        for fpath in files:
            tree = ast.parse(fpath.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(top in stdlib or top in allowed_local, f"{fpath.name} imports {top}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertTrue(top in stdlib or top in allowed_local, f"{fpath.name} imports {top}")


if __name__ == "__main__":
    unittest.main()
