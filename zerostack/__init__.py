"""
ZeroStack: Zero-Dependency Enterprise Agent Infrastructure
==========================================================
Unified high-performance agent infrastructure coordinating:
- ZeroLeak: Sub-millisecond PII de-identification & ephemeral token vaults
- HyperGate: BM25 semantic tool pruning & circuit-breaker rate limiting
- ZeroMCP: Low-latency Model Context Protocol JSON-RPC 2.0 tool execution
- ZeroLoop: Durable SQLite WAL state machines with crash rehydration
- AgentTrace: Zero-overhead W3C distributed tracing & OTLP telemetry sinks
- ZeroGuard: Deterministic sub-millisecond policy firewall & skill typechecker

100% Python Standard Library. Zero 3rd-Party Dependencies. Air-Gapped Ready.
"""

from zerostack.config import EnterpriseConfig
from zerostack.pipeline import ZeroStackPipeline, ZeroStackSession
from zerostack.middleware import wrap_openai, wrap_anthropic, wrap_llm
from zerostack.doctor import run_doctor_audit
from zerostack.storage import (
    JournalStore,
    TelemetryStore,
    GatewayTelemetryStore,
    SQLiteHardenedProfile,
    PostgresJournalAdapter,
    PostgresTelemetryAdapter,
)
from zerostack.byok import (
    BYOKRequiredError,
    BYOKEnvelope,
    BYOKKeyProvider,
    BYOKGuard,
    ApprovalKeySpec,
    ApprovalEvalResult,
    build_byok_aad,
    compute_action_sha256,
    sign_approval_envelope,
    verify_approval_envelope,
    evaluate_approval,
)
from zerostack.enforcement import (
    CanonicalOperation,
    PolicySnapshot,
    PolicySnapshotManager,
    EnforcementDecision,
    AuthoritativeEnforcer,
)
from ecosystem_loader import zeroleak, zeroguard

# Re-export CustomEntityRule and ZeroGuard policy primitives for zero-friction rules
CustomEntityRule = zeroleak.CustomEntityRule
ZeroGuardEngine = zeroguard.ZeroGuardEngine
PolicyRule = zeroguard.PolicyRule
EnforcementLevel = zeroguard.EnforcementLevel
RuleTrigger = zeroguard.RuleTrigger
PolicyDecision = zeroguard.PolicyDecision
PolicyViolationError = zeroguard.PolicyViolationError

# Gate G2 v2.0 re-exports (additive; preserves v1.1 API surface & __version__)
# ecosystem_loader adds zeroleak-py/ and hypergate-py/ to sys.path so sibling modules resolve cleanly.
from zeroleak_v2 import (
    ShadowSegmentMap,
    ThreeRepMasker,
    TextDeltaUnmasker,
    StructuredStreamUnmasker,
)
from retention_policy import (
    RetentionAttestation,
    RetentionDecision,
    RetentionPolicy,
)
from egress_policy import (
    EgressRule,
    EgressDecision,
    EgressPolicy,
    PinnedEgressHTTPAdapter,
)
from gateway_v2 import (
    GatewayValidationError,
    GatewayV2Dispatcher,
    PrivateGatewayV2Server,
    parse_sse_byte_stream,
    make_pinned_sse_stream_transport,
)
from cloud_auth import (
    CloudAuthError,
    sign_aws_sigv4_headers,
    encode_aws_eventstream_frame,
    parse_aws_eventstream_chunks,
    validate_azure_api_version,
    build_azure_openai_headers,
    VertexOAuthTokenProvider,
    build_provider_auth_headers,
)

# Gate G3 v2.0 re-exports (additive; preserves v1.1 API surface & __version__)
from budget_v2 import (
    BudgetError,
    ReservationState,
    BudgetReservation,
    SettlementReceipt,
    is_sqlite_wal_reset_safe,
    check_sqlite_wal_safety,
    ceil_micro_usd,
    PostgresBudgetBackend,
    BudgetLedgerV2,
)
from killswitch_v2 import (
    KillswitchReceiptStatus,
    KillswitchState,
    KillswitchDecision,
    KillswitchApplyResult,
    KillswitchController,
    KillswitchClient,
)
from sandbox_v2 import (
    SandboxAuditReport,
    AgentContainerProfile,
    CredentialFreeSandbox,
)
from zerostack.hitl_runtime import (
    VolatileVaultPolicy,
    ProposalStatus,
    HITLProposal,
    HITLDispatchResult,
    HITLApprovalStore,
    BurnInStepClass,
    BurnInRecord,
    BurnInReadinessReport,
    DryRunBurnInTracker,
)
from enterprise_sql_connector import (
    SUPPORTED_SQL_DIALECTS,
    SQLValidationError,
    SQLAdapterError,
    SQLQueryResult,
    validate_readonly_sql,
    SQLiteReadOnlyAdapter,
    PEP249ReadOnlyAdapter,
    SnowflakeSQLAPIAdapter,
    BigQueryRESTAdapter,
    DatabricksSQLAPIAdapter,
    EnterpriseSQLConnector,
)
from solo_local_pack import (
    GitConnectorError,
    GitCommandResult,
    ReadOnlyGitConnector,
)
from webhook_worker_v2 import (
    WebhookProcessResult,
    sign_webhook_payload,
    verify_webhook_signature,
    SignedWebhookWorker,
)

# Gate G4 v2.0 re-exports (additive; preserves v1.1 API surface & __version__)
from audit_outbox_v2 import (
    AuditEventClass,
    OutboxExportState,
    AuditOutboxError,
    AuditChainVerification,
    AuditEventRecord,
    compute_salted_payload_digest,
    compute_chain_event_hash,
    verify_audit_chain_kernel,
    AuditOutboxV2,
)
from otlp_exporter_v2 import (
    OTLPDisposition,
    OTLPExportResult,
    classify_otlp_response,
    build_otlp_logs_payload,
    build_otlp_traces_payload,
    OTLPHTTPExporterV2,
)
from ast_code_graph import (
    EXPERIMENTAL as AST_CODE_GRAPH_EXPERIMENTAL,
    GroupMembershipState,
    SymbolACL,
    GraphIdentity,
    GraphNode,
    GraphSliceResult,
    is_node_authorized,
    acl_filter_graph_traversal,
    ASTCodeGraph,
)
from zerostack.golden_eval import (
    EvalCaseResult,
    EvalSuiteReport,
    capture_golden_case,
    seal_golden_suite,
    save_golden_suite,
    write_junit_xml,
    run_golden_eval_suite,
)

# Gate G5 v2.0 GA re-exports
from zerostack.arb_report import (
    EvidenceState,
    ControlEvidence,
    ARBReport,
    generate_arb_report,
    ClaimsFinding,
    ClaimsAuditResult,
    run_claims_audit,
)
from zerostack.init_scaffold import (
    InitScaffoldError,
    InitScaffoldResult,
    scaffold_level,
)
from zerostack.migration_v2 import (
    V2_TABLES,
    MigrationError,
    MigrationReceipt,
    RollbackReceipt,
    inspect_schema_version,
    upgrade_v1_to_v2,
    rollback_v2_to_v1,
)

__version__ = "2.1.0"
__all__ = [
    "EnterpriseConfig",
    "ZeroStackPipeline",
    "ZeroStackSession",
    "CustomEntityRule",
    "ZeroGuardEngine",
    "PolicyRule",
    "EnforcementLevel",
    "RuleTrigger",
    "PolicyDecision",
    "PolicyViolationError",
    "JournalStore",
    "TelemetryStore",
    "GatewayTelemetryStore",
    "SQLiteHardenedProfile",
    "PostgresJournalAdapter",
    "PostgresTelemetryAdapter",
    "BYOKRequiredError",
    "BYOKEnvelope",
    "BYOKKeyProvider",
    "BYOKGuard",
    "ApprovalKeySpec",
    "ApprovalEvalResult",
    "build_byok_aad",
    "compute_action_sha256",
    "sign_approval_envelope",
    "verify_approval_envelope",
    "evaluate_approval",
    "CanonicalOperation",
    "PolicySnapshot",
    "PolicySnapshotManager",
    "EnforcementDecision",
    "AuthoritativeEnforcer",
    "ShadowSegmentMap",
    "ThreeRepMasker",
    "TextDeltaUnmasker",
    "StructuredStreamUnmasker",
    "RetentionAttestation",
    "RetentionDecision",
    "RetentionPolicy",
    "EgressRule",
    "EgressDecision",
    "EgressPolicy",
    "PinnedEgressHTTPAdapter",
    "GatewayValidationError",
    "GatewayV2Dispatcher",
    "PrivateGatewayV2Server",
    "parse_sse_byte_stream",
    "make_pinned_sse_stream_transport",
    "CloudAuthError",
    "sign_aws_sigv4_headers",
    "encode_aws_eventstream_frame",
    "parse_aws_eventstream_chunks",
    "validate_azure_api_version",
    "build_azure_openai_headers",
    "VertexOAuthTokenProvider",
    "build_provider_auth_headers",
    "BudgetError",
    "ReservationState",
    "BudgetReservation",
    "SettlementReceipt",
    "is_sqlite_wal_reset_safe",
    "check_sqlite_wal_safety",
    "ceil_micro_usd",
    "PostgresBudgetBackend",
    "BudgetLedgerV2",
    "KillswitchReceiptStatus",
    "KillswitchState",
    "KillswitchDecision",
    "KillswitchApplyResult",
    "KillswitchController",
    "KillswitchClient",
    "SandboxAuditReport",
    "AgentContainerProfile",
    "CredentialFreeSandbox",
    "VolatileVaultPolicy",
    "ProposalStatus",
    "HITLProposal",
    "HITLDispatchResult",
    "HITLApprovalStore",
    "BurnInStepClass",
    "BurnInRecord",
    "BurnInReadinessReport",
    "DryRunBurnInTracker",
    "SUPPORTED_SQL_DIALECTS",
    "SQLValidationError",
    "SQLAdapterError",
    "SQLQueryResult",
    "validate_readonly_sql",
    "SQLiteReadOnlyAdapter",
    "PEP249ReadOnlyAdapter",
    "SnowflakeSQLAPIAdapter",
    "BigQueryRESTAdapter",
    "DatabricksSQLAPIAdapter",
    "EnterpriseSQLConnector",
    "GitConnectorError",
    "GitCommandResult",
    "ReadOnlyGitConnector",
    "WebhookProcessResult",
    "sign_webhook_payload",
    "verify_webhook_signature",
    "SignedWebhookWorker",
    "AuditEventClass",
    "OutboxExportState",
    "AuditOutboxError",
    "AuditChainVerification",
    "AuditEventRecord",
    "compute_salted_payload_digest",
    "compute_chain_event_hash",
    "verify_audit_chain_kernel",
    "AuditOutboxV2",
    "OTLPDisposition",
    "OTLPExportResult",
    "classify_otlp_response",
    "build_otlp_logs_payload",
    "build_otlp_traces_payload",
    "OTLPHTTPExporterV2",
    "AST_CODE_GRAPH_EXPERIMENTAL",
    "GroupMembershipState",
    "SymbolACL",
    "GraphIdentity",
    "GraphNode",
    "GraphSliceResult",
    "is_node_authorized",
    "acl_filter_graph_traversal",
    "ASTCodeGraph",
    "EvalCaseResult",
    "EvalSuiteReport",
    "capture_golden_case",
    "seal_golden_suite",
    "save_golden_suite",
    "write_junit_xml",
    "run_golden_eval_suite",
    "EvidenceState",
    "ControlEvidence",
    "ARBReport",
    "generate_arb_report",
    "ClaimsFinding",
    "ClaimsAuditResult",
    "run_claims_audit",
    "InitScaffoldError",
    "InitScaffoldResult",
    "scaffold_level",
    "V2_TABLES",
    "MigrationError",
    "MigrationReceipt",
    "RollbackReceipt",
    "inspect_schema_version",
    "upgrade_v1_to_v2",
    "rollback_v2_to_v1",
    "wrap_openai",
    "wrap_anthropic",
    "wrap_llm",
    "run_doctor_audit",
    "__version__",
]
