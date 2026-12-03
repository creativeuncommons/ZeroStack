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
from ecosystem_loader import zeroleak, zeroguard

# Re-export CustomEntityRule and ZeroGuard policy primitives for zero-friction rules
CustomEntityRule = zeroleak.CustomEntityRule
ZeroGuardEngine = zeroguard.ZeroGuardEngine
PolicyRule = zeroguard.PolicyRule
EnforcementLevel = zeroguard.EnforcementLevel
RuleTrigger = zeroguard.RuleTrigger
PolicyDecision = zeroguard.PolicyDecision
PolicyViolationError = zeroguard.PolicyViolationError

__version__ = "1.1.0"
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
    "wrap_openai",
    "wrap_anthropic",
    "wrap_llm",
    "run_doctor_audit",
    "__version__",
]
