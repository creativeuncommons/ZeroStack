"""
ZeroStack High-Performance Production Pipeline
=============================================
Unified enterprise orchestration coordinating:
1. ZeroLeak: Sub-millisecond pre-inference PII/secret masking and vault mapping.
2. HyperGate: BM25 semantic tool pruning (reducing token context costs by 40-70%).
3. ZeroGuard: Sub-millisecond deterministic policy firewall & surrogate egress defense.
4. ZeroMCP: Zero-overhead Model Context Protocol JSON-RPC 2.0 tool execution.
5. ZeroLoop: Commit-before-step durable SQLite WAL state machine with crash rehydration.
6. AgentTrace: Distributed W3C traceparent logging and OTLP telemetry sinks.

Zero external dependencies: 100% Python standard library.
"""

import os
import sys
import time
import json
import uuid
from typing import Dict, Any, List, Optional, Callable, Tuple
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeromcp, hypergate, zeroleak, zeroloop, agenttrace, zeroguard
from zerostack.config import EnterpriseConfig

MAX_INPUT_CHARS = 2_000_000


def take_bounded_slice(text: str, max_chars: int = MAX_INPUT_CHARS) -> str:
    """Defensive stream ingestion bounds: takes a safe slice to prevent memory exhaustion."""
    if len(text) > max_chars:
        return text[:max_chars]
    return text


class ZeroStackSession:
    """Manages state, masking, policy checks, and tracing for an individual execution session."""

    def __init__(self, pipeline: "ZeroStackPipeline", session_id: str, *, clear_vault_on_exit: bool = False):
        self.pipeline = pipeline
        self.session_id = session_id
        self.clear_vault_on_exit = bool(clear_vault_on_exit)
        self.root_span = None
        self.trace_id = None
        self.vault_trace_id = f"sess:{session_id}"
        self.root_span_id = None
        self.w3c_traceparent = None
        self.loop = None
        self.step_idx = 0
        self.unmasked_fields_skipped = 0
        self.policy_checks = 0
        self.policy_blocked = 0
        self._masked_count = 0
        self._keep_vault_alive = not self.clear_vault_on_exit
        self._turn_loop_id = session_id

    def __enter__(self):
        # 1. Start root telemetry span
        self.span_ctx = self.pipeline.tracer.span(
            f"{self.pipeline.config.app_name}.turn",
            kind=agenttrace.SpanKind.AGENT
        )
        self.root_span = self.span_ctx.__enter__()
        self.trace_id = self.root_span.trace_id
        self.root_span_id = self.root_span.span_id
        self.w3c_traceparent = agenttrace.format_traceparent(self.trace_id, self.root_span_id)
        self.root_span.set_attribute("session_id", self.session_id)
        self.root_span.set_attribute("w3c.traceparent", self.w3c_traceparent)

        # 2. Initialize durable loop if enabled (supports multi-turn sessions without COMPLETED crash)
        if self.pipeline.config.enable_wal_journal:
            custom_journal = (
                self.pipeline.config.journal_factory(self.session_id)
                if self.pipeline.config.journal_factory is not None
                else None
            )
            turn_seq = self.pipeline._next_turn_seq(self.session_id)
            eff_loop_id = self.session_id if turn_seq == 0 else f"{self.session_id}__t{turn_seq}"
            self._turn_loop_id = eff_loop_id
            try:
                self.loop = zeroloop.DurableLoop(
                    loop_id=eff_loop_id,
                    task_name=self.pipeline.config.app_name,
                    storage_dir=self.pipeline.config.storage_dir,
                    sharded_subdirs=self.pipeline.config.sharded_loop_subdirs,
                    journal=custom_journal,
                )
                if self.loop.state == zeroloop.LoopState.COMPLETED:
                    try:
                        self.loop.journal.close()
                    except Exception:
                        pass
                    eff_loop_id = f"{self.session_id}__t{int(time.time() * 1000)}_{os.getpid()}"
                    self._turn_loop_id = eff_loop_id
                    self.loop = zeroloop.DurableLoop(
                        loop_id=eff_loop_id,
                        task_name=self.pipeline.config.app_name,
                        storage_dir=self.pipeline.config.storage_dir,
                        sharded_subdirs=self.pipeline.config.sharded_loop_subdirs,
                    )
            except Exception:
                raise
            self.loop.journal.set_meta("session_id", self.session_id)
            self.loop.journal.set_meta("traceparent", self.w3c_traceparent)
            self.loop.journal.set_meta("trace_id", self.trace_id)
            self.loop.start()

        return self

    def purge_vault(self) -> None:
        if hasattr(self.pipeline.vault, "vault"):
            for tid in {self.vault_trace_id, self.trace_id}:
                if tid:
                    try:
                        self.pipeline.vault.vault.purge(tid)
                    except Exception:
                        pass

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            if self.loop:
                if self.loop.state != zeroloop.LoopState.COMPLETED:
                    if exc_type is None:
                        self.loop.complete(final_output="Session turn finished cleanly")
                    else:
                        self.loop.journal.close()
                else:
                    self.loop.journal.close()
        finally:
            if self.clear_vault_on_exit and not self._keep_vault_alive:
                self.purge_vault()
            if self.span_ctx:
                if exc_type:
                    self.root_span.set_attribute("error", True)
                    self.root_span.set_attribute("error.message", str(exc_val))
                self.span_ctx.__exit__(exc_type, exc_val, exc_tb)
            self.pipeline.tracer.flush(timeout=5.0)

    def mask(self, text: str) -> str:
        """De-identifies sensitive entities using v2 NFKC+Cf-safe ThreeRepMasker (conversation-scoped vault)."""
        if getattr(self.pipeline, "_three_rep_masker", None) is not None:
            try:
                res = self.pipeline._three_rep_masker.mask(text, self.vault_trace_id)
                self._masked_count += len(getattr(res, "mapped_spans", ()))
                return res.redacted_transport
            except Exception:
                pass
        return self.pipeline.vault.mask(text, trace_id=self.vault_trace_id)

    def unmask(self, text: str) -> str:
        """Restitutes surrogate tokens back to their raw values in-memory."""
        return self.pipeline.vault.unmask(text, trace_id=self.vault_trace_id)

    @property
    def entities_masked(self) -> int:
        """Returns the cumulative count of masked entities recorded for this session vault."""
        tid = self.vault_trace_id or self.trace_id
        if not tid:
            return self._masked_count
        receipt = self.pipeline.vault.get_audit_receipt(tid)
        receipt_cnt = int(getattr(receipt, "masked_count", 0)) if receipt is not None else 0
        vault_cnt = 0
        sv = getattr(self.pipeline.vault, "vault", None)
        if sv is not None:
            try:
                sessions = getattr(sv, "_sessions", {})
                if isinstance(sessions, dict) and tid in sessions:
                    vault_cnt = len(sessions[tid])
            except Exception:
                pass
        return max(self._masked_count, receipt_cnt, vault_cnt)

    def evaluate_command(self, command: str) -> zeroguard.EvaluationVerdict:
        """Evaluates a shell command against ZeroGuard deterministic policy rules."""
        self.policy_checks += 1
        verdict = self.pipeline.guard.evaluate_command(command, session_id=self.session_id)
        if not verdict.allowed:
            self.policy_blocked += 1
        return verdict

    def evaluate_write(self, path: str, content: Optional[str] = None) -> zeroguard.EvaluationVerdict:
        """Evaluates a file write path against ZeroGuard deterministic policy rules."""
        self.policy_checks += 1
        verdict = self.pipeline.guard.evaluate_write(path, content=content, session_id=self.session_id)
        if not verdict.allowed:
            self.policy_blocked += 1
        return verdict

    def _mask_structure(self, obj: Any, _depth: int = 0) -> Any:
        """Recursively masks strings and string dict keys before WAL persistence or return."""
        if _depth > 32:
            raise ValueError("ZeroStack _mask_structure max recursion depth (32) exceeded")
        if isinstance(obj, str):
            return self.mask(obj)
        if isinstance(obj, dict):
            return {
                (self.mask(k) if isinstance(k, str) else k): self._mask_structure(v, _depth + 1)
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [self._mask_structure(item, _depth + 1) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self._mask_structure(item, _depth + 1) for item in obj)
        return obj

    def _unmask_structure(self, obj: Any, _depth: int = 0) -> Any:
        """Recursively unmasks surrogate tokens across values and string dict keys in-memory."""
        if _depth > 32:
            raise ValueError("ZeroStack _unmask_structure max recursion depth (32) exceeded")
        if isinstance(obj, str):
            return self.unmask(obj)
        if isinstance(obj, dict):
            return {
                (self.unmask(k) if isinstance(k, str) else k): self._unmask_structure(v, _depth + 1)
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [self._unmask_structure(item, _depth + 1) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self._unmask_structure(item, _depth + 1) for item in obj)
        return obj

    def prune_tools(
        self,
        query: str,
        tools: List[Dict[str, Any]],
        top_k: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """Pre-filters policy-banned tools via ZeroGuard, then prunes to top-K via HyperGate BM25."""
        if not tools:
            return tools

        candidate_tools = tools
        if self.pipeline.config.enable_policy_guard:
            candidate_tools = self.pipeline.guard.filter_allowed_tools(candidate_tools)

        if not self.pipeline.config.enable_bm25_pruning or not candidate_tools:
            return candidate_tools

        k = top_k or self.pipeline.config.default_top_k_tools
        pruner = hypergate.ToolPruner(candidate_tools)
        return pruner.prune(query, top_k=k, enable_toolpacks=self.pipeline.config.enable_toolpacks)

    def execute_mcp_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Executes a tool call via ZeroMCP JSON-RPC with ZeroGuard pre-dispatch check, WAL masking, and restore."""
        self.step_idx += 1
        with self.pipeline.tracer.span(
            f"tool.{tool_name}",
            kind=agenttrace.SpanKind.TOOL,
            trace_id=self.trace_id,
            parent_span_id=self.root_span_id
        ) as tspan:
            tspan.set_attribute("tool.name", tool_name)

            # Mask inputs strictly before policy scan & durable WAL journaling (zero raw PII on disk)
            masked_arguments = self._mask_structure(arguments or {})

            # Deterministic ZeroGuard pre-dispatch enforcement (incl. ZeroLeak surrogate egress scan)
            if self.pipeline.config.enable_policy_guard:
                verdict = self.pipeline.guard.evaluate_tool_call(
                    tool_name,
                    masked_arguments,
                    session_id=self.session_id,
                )
                self.policy_checks += 1
                tspan.set_attribute("policy.decision", verdict.decision.value)
                tspan.set_attribute("policy.rule_id", verdict.rule_id or "")
                tspan.set_attribute("policy.risk_score", verdict.risk_score)
                tspan.set_attribute("policy.escalated", verdict.escalated)
                if not verdict.allowed:
                    self.policy_blocked += 1
                    tspan.set_attribute("error", True)
                    raise zeroguard.PolicyViolationError(verdict)

            def _invoke_mcp_masked(*_args, **_kwargs) -> Dict[str, Any]:
                # Restore authentic parameters strictly in memory for ZeroMCP dispatch
                dispatch_arguments = self._unmask_structure(masked_arguments)
                rpc_req = {
                    "jsonrpc": "2.0",
                    "id": self.step_idx,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": dispatch_arguments}
                }
                resp = zeromcp.handle_single_request(rpc_req)
                if "error" in resp and isinstance(resp["error"], dict) and resp["error"].get("code") == -32600:
                    init_resp = zeromcp.handle_single_request({
                        "jsonrpc": "2.0",
                        "id": 0,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": self.pipeline.config.app_name, "version": "1.0.0"},
                        },
                    })
                    if init_resp and "error" not in init_resp:
                        zeromcp.handle_single_request({
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized",
                            "params": {},
                        })
                        resp = zeromcp.handle_single_request(rpc_req)
                if "error" in resp:
                    masked_err = self._mask_structure(resp["error"])
                    raise RuntimeError(f"ZeroMCP tool execution error for '{tool_name}': {masked_err}")
                return self._mask_structure(resp.get("result", {}))

            if self.loop:
                self.loop.step_start(
                    step_name=f"step_{self.step_idx}_{tool_name}",
                    inputs={"tool_name": tool_name, "arguments": masked_arguments},
                )
                masked_res = self.loop.execute_tool(
                    tool_name=tool_name,
                    tool_fn=_invoke_mcp_masked,
                    inputs=masked_arguments,
                )
                self.loop.step_complete(outputs=masked_res)
                return masked_res

            return _invoke_mcp_masked()


class ZeroStackPipeline:
    """Enterprise-grade coordinator for the 6-engine ZeroStack software suite."""

    def __init__(self, config: Optional[EnterpriseConfig] = None):
        self.config = config or EnterpriseConfig()

        # Initialize AgentTrace (supports hardened PID sharding or pluggable Postgres TelemetryStore)
        self.tracer = agenttrace.AgentTracer(
            service_name=self.config.app_name,
            storage_dir=self.config.trace_dir,
            storage=self.config.telemetry_store,
            shard_by_pid=self.config.shard_by_pid,
            async_batching=self.config.async_telemetry_batching,
        )

        # Persistent ZeroLeak instance + v2 NFKC+Cf-safe ThreeRepMasker
        self._vault = None
        self._init_vault()
        try:
            from zeroleak_v2 import ThreeRepMasker
            self._three_rep_masker = ThreeRepMasker(self._vault) if self._vault is not None else None
        except Exception:
            self._three_rep_masker = None
        self._session_turn_seq: dict = {}

        # Deterministic ZeroGuard policy engine
        self._guard = None
        self._init_guard()

        # Fail-closed BYOK guard (refuses startup if required without vetted provider)
        from zerostack.byok import BYOKGuard
        self.byok_guard = BYOKGuard(
            required=bool(self.config.byok_required),
            provider=self.config.byok_provider,
        )

    def _next_turn_seq(self, session_id: str) -> int:
        seq = self._session_turn_seq.get(session_id, 0)
        self._session_turn_seq[session_id] = seq + 1
        return seq

    def flush(self, timeout: float = 5.0) -> bool:
        """Flushes buffered telemetry spans to persistent storage."""
        if hasattr(self, "tracer") and self.tracer is not None:
            return self.tracer.flush(timeout=timeout)
        return True

    def purge_session(self, session_id: str) -> None:
        """Explicitly purge all volatile RAM PII surrogates for a conversation session."""
        if self._vault is not None and hasattr(self._vault, "vault"):
            try:
                self._vault.vault.purge(f"sess:{session_id}")
            except Exception:
                pass
        self._session_turn_seq.pop(session_id, None)

    def close(self):
        """Flushes buffered spans, purges active session vaults, and closes storage connections."""
        if self._vault is not None and hasattr(self._vault, "vault"):
            for sid in list(self._session_turn_seq.keys()):
                try:
                    self._vault.vault.purge(f"sess:{sid}")
                except Exception:
                    pass
        if hasattr(self, "tracer") and self.tracer is not None:
            self.tracer.close()

    def _init_vault(self):
        if self.config.custom_rules:
            self._vault = zeroleak.ZeroLeak(custom_rules=self.config.custom_rules)
        else:
            self._vault = zeroleak.ZeroLeak()
        try:
            from zeroleak_v2 import ThreeRepMasker
            self._three_rep_masker = ThreeRepMasker(self._vault) if self._vault is not None else None
        except Exception:
            self._three_rep_masker = None

    def _init_guard(self):
        rules = list(self.config.policy_rules)
        if self.config.policy_path and Path(self.config.policy_path).exists():
            loaded, _ = zeroguard.load_policy_file(self.config.policy_path)
            rules.extend(loaded)
        if self.config.block_surrogate_egress_tools:
            rules.append(
                zeroguard.PolicyRule(
                    rule_id="zerostack-surrogate-egress",
                    trigger=zeroguard.RuleTrigger.TOOL,
                    level=zeroguard.EnforcementLevel.ENFORCE,
                    deny_tools=list(self.config.block_surrogate_egress_tools),
                    block_surrogate_egress=True,
                    say="Masked PII surrogate tokens are blocked from leaving via external egress tools.",
                    fix="Strip surrogate tokens or route through an approved internal tool.",
                )
            )
        self._guard = zeroguard.ZeroGuardEngine(rules=rules)

    @property
    def vault(self):
        if self._vault is None:
            self._init_vault()
        return self._vault

    @property
    def guard(self) -> zeroguard.ZeroGuardEngine:
        if self._guard is None:
            self._init_guard()
        return self._guard

    @classmethod
    def create_enterprise(
        cls,
        app_name: str = "EnterpriseAgent",
        custom_rules: Optional[List[zeroleak.CustomEntityRule]] = None,
        storage_dir: Optional[str] = None,
        trace_dir: Optional[str] = None,
        policy_rules: Optional[List[zeroguard.PolicyRule]] = None,
        policy_path: Optional[str] = None,
    ) -> "ZeroStackPipeline":
        """Factory constructor for zero-boilerplate enterprise initialization."""
        cfg = EnterpriseConfig(
            app_name=app_name,
            storage_dir=storage_dir,
            trace_dir=trace_dir,
            custom_rules=custom_rules or [],
            policy_rules=policy_rules or [],
            policy_path=policy_path,
        )
        return cls(cfg)

    def add_custom_rule(
        self,
        name: str,
        pattern: str,
        priority: int = 50,
        entropy_threshold: Optional[float] = None,
        description: str = ""
    ) -> "ZeroStackPipeline":
        """Registers a custom organization-specific sensitivity rule and updates the vault."""
        self.config.add_custom_rule(
            name=name,
            pattern=pattern,
            priority=priority,
            entropy_threshold=entropy_threshold,
            description=description
        )
        self._init_vault()
        return self

    def add_policy_rule(
        self,
        rule_id: str,
        trigger: str,
        *,
        level: str = "enforce",
        deny: Optional[List[str]] = None,
        pattern: Optional[str] = None,
        deny_tools: Optional[List[str]] = None,
        block_surrogate_egress: bool = False,
        say: str = "",
        fix: str = "",
        ok: Optional[List[str]] = None,
        bad: Optional[List[str]] = None,
    ) -> "ZeroStackPipeline":
        """Registers a ZeroGuard policy rule on this pipeline."""
        self.config.add_policy_rule(
            rule_id=rule_id,
            trigger=trigger,
            level=level,
            deny=deny,
            pattern=pattern,
            deny_tools=deny_tools,
            block_surrogate_egress=block_surrogate_egress,
            say=say,
            fix=fix,
            ok=ok,
            bad=bad,
        )
        self._init_guard()
        return self

    def session(
        self,
        session_id: Optional[str] = None,
        identity: Optional[Any] = None,
        *,
        clear_vault_on_exit: bool = False,
    ) -> ZeroStackSession:
        """Creates an execution context for an individual multi-turn agent interaction."""
        sid = session_id or f"session_{uuid.uuid4().hex[:12]}"
        sess = ZeroStackSession(self, sid, clear_vault_on_exit=clear_vault_on_exit)
        sess.identity = identity
        return sess

    def execute_turn(
        self,
        session_id: str,
        user_prompt: str,
        available_tools: Optional[List[Dict[str, Any]]] = None,
        inference_fn: Optional[Callable[[str, List[Dict[str, Any]]], str]] = None
    ) -> Dict[str, Any]:
        """
        Executes a complete turnkey agent turn with pre-inference masking,
        ZeroGuard capability pre-filtering, BM25 tool pruning, durable WAL commit,
        inference, and post-inference re-identification.
        """
        t0 = time.perf_counter()
        safe_input = take_bounded_slice(user_prompt)
        with self.session(session_id) as sess:
            # 1. Pre-inference masking
            masked_prompt = sess.mask(safe_input)

            # 2. ZeroGuard capability filtering + HyperGate BM25 tool pruning
            pruned_tools = sess.prune_tools(masked_prompt, available_tools or [])

            # 3. Model Inference (if callable provided)
            raw_model_response = ""
            if inference_fn:
                raw_model_response = inference_fn(masked_prompt, pruned_tools)
            else:
                raw_model_response = f"Simulated response acknowledging: {masked_prompt}"

            # 4. Post-inference re-identification
            clean_output = sess.unmask(raw_model_response)

            duration_ms = (time.perf_counter() - t0) * 1000.0

            return {
                "session_id": session_id,
                "trace_id": sess.trace_id,
                "w3c_traceparent": sess.w3c_traceparent,
                "masked_prompt": masked_prompt,
                "tools_presented": len(pruned_tools),
                "model_response": clean_output,
                "entities_masked": sess.entities_masked,
                "unmasked_fields_skipped": sess.unmasked_fields_skipped,
                "policy_checks": sess.policy_checks,
                "policy_blocked": sess.policy_blocked,
                "latency_ms": round(duration_ms, 3),
            }
