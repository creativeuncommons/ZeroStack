"""
ZeroStack Enterprise Configuration & Rule Registry
==================================================
Provides declarative enterprise configuration with sensible production defaults,
environment variable overrides, and custom PII sensitivity rule binding.

Zero external dependencies: 100% Python standard library.
"""

import os
import sys
from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass, field
from pathlib import Path

# Add parent directory for submodule ecosystem loader
PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroleak


@dataclass
class EnterpriseConfig:
    """Enterprise-grade configuration for the ZeroStack pipeline."""
    app_name: str = "ZeroStackEnterpriseAgent"
    storage_dir: Optional[str] = None
    trace_dir: Optional[str] = None
    default_top_k_tools: int = 5
    enable_bm25_pruning: bool = True
    enable_toolpacks: bool = False
    enable_wal_journal: bool = True
    enable_otlp_tracing: bool = True
    max_durable_steps: int = 50
    shard_by_pid: bool = False
    sharded_loop_subdirs: bool = False
    async_telemetry_batching: bool = True
    journal_factory: Optional[Callable[[str], Any]] = None
    telemetry_store: Optional[Any] = None
    custom_rules: List[zeroleak.CustomEntityRule] = field(default_factory=list)

    @classmethod
    def from_env(cls) -> "EnterpriseConfig":
        """Loads configuration from environment variables with ZEROSTACK_* prefix."""
        storage_dir = os.environ.get("ZEROSTACK_STORAGE_DIR")
        trace_dir = os.environ.get("ZEROSTACK_TRACE_DIR")
        app_name = os.environ.get("ZEROSTACK_APP_NAME", "ZeroStackEnterpriseAgent")
        top_k = int(os.environ.get("ZEROSTACK_TOP_K_TOOLS", "5"))
        enable_pruning = os.environ.get("ZEROSTACK_ENABLE_PRUNING", "true").lower() in ("1", "true", "yes")
        shard_by_pid = os.environ.get("ZEROSTACK_SHARD_BY_PID", "false").lower() in ("1", "true", "yes")
        sharded_loop_subdirs = os.environ.get("ZEROSTACK_SHARD_LOOP_SUBDIRS", "false").lower() in ("1", "true", "yes")
        async_batching = os.environ.get("ZEROSTACK_ASYNC_BATCHING", "true").lower() not in ("0", "false", "no")

        return cls(
            app_name=app_name,
            storage_dir=storage_dir,
            trace_dir=trace_dir,
            default_top_k_tools=top_k,
            enable_bm25_pruning=enable_pruning,
            shard_by_pid=shard_by_pid,
            sharded_loop_subdirs=sharded_loop_subdirs,
            async_telemetry_batching=async_batching,
        )

    def add_custom_rule(
        self,
        name: str,
        pattern: str,
        priority: int = 50,
        entropy_threshold: Optional[float] = None,
        description: str = ""
    ) -> "EnterpriseConfig":
        """Registers a novel organization-specific sensitivity rule."""
        rule = zeroleak.CustomEntityRule(
            name=name,
            pattern=pattern,
            priority=priority,
            entropy_threshold=entropy_threshold,
            description=description
        )
        self.custom_rules.append(rule)
        return self
