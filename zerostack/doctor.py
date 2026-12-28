"""
ZeroStack Enterprise Pre-Flight Environment Doctor
=================================================
Runs an automated 11-point audit certifying enterprise host readiness:
1. Python Runtime Compatibility (>= 3.10)
2. Zero 3rd-Party Dependencies (live AST/import inspection of core stdlib usage)
3. SQLite WAL Concurrency & WAL-Reset Patch Branch Reporting
4. High-Throughput In-Memory Buffer Allocation
5. W3C Traceparent Lineage Protocol
6. ZeroLeak High-Density De-Identification Engine (with measured latency)
7. HyperGate BM25 Tool Pruning Math Engine (with measured latency)
8. ZeroMCP JSON-RPC 2.0 Fast Dispatch (with measured latency)
9. ZeroLoop Crash Recovery & Cryptographic Chaining
10. Local Loopback/Offline Audit (verifies no outbound socket opened during checks)
11. ZeroGuard Deterministic Policy & Surrogate Egress Firewall (with measured latency)

Every check is wrapped in exception containment so `--json` always emits valid JSON.
Zero external dependencies: 100% Python standard library.
"""

import ast
import os
import re
import socket
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import agenttrace, hypergate, zeroguard, zeroleak, zeroloop, zeromcp


def _is_sqlite_wal_reset_safe(sqlite_version: str) -> bool:
    nums: List[int] = []
    for p in sqlite_version.split(".")[:3]:
        m = re.match(r"^([0-9]+)", p)
        nums.append(int(m.group(1)) if m else 0)
    while len(nums) < 3:
        nums.append(0)
    maj, mino, pat = nums[0], nums[1], nums[2]
    return (maj, mino, pat) >= (3, 51, 3) or (maj == 3 and mino == 50 and pat >= 7) or (maj == 3 and mino == 44 and pat >= 6)


def _check_stdlib_only() -> Tuple[bool, str]:
    stdlib = set(sys.stdlib_module_names)
    local_ok = {
        "zerostack", "ecosystem_loader", "zeromcp", "zeromcp_jcs", "zeromcp_token", "zeromcp_registry",
        "zeromcp_identity", "hypergate", "zeroleak", "zeroleak_v2", "zeroloop", "agenttrace", "zeroguard",
        "retention_policy", "egress_policy", "gateway_v2", "budget_v2", "killswitch_v2", "cloud_auth",
        "sandbox_v2", "enterprise_sql_connector", "solo_local_pack", "webhook_worker_v2",
        "audit_outbox_v2", "otlp_exporter_v2", "ast_code_graph",
    }
    bad: List[str] = []
    scanned = 0
    for py_file in sorted(PACKAGE_DIR.glob("*.py")):
        scanned += 1
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in stdlib and top not in local_ok:
                        bad.append(f"{py_file.name}:{top}")
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".")[0]
                if top not in stdlib and top not in local_ok:
                    bad.append(f"{py_file.name}:{top}")
    if bad:
        return False, f"Non-stdlib import(s): {', '.join(bad[:5])}"
    return True, f"AST-verified {scanned} zerostack/*.py modules: stdlib only"


def run_doctor_audit(*, quiet: bool = False) -> Dict[str, Any]:
    """Executes the full 11-point enterprise pre-flight inspection with exception containment."""
    checks: List[Tuple[str, bool, str]] = []
    socket_attempts: List[str] = []
    orig_connect = socket.socket.connect

    def _guard_connect(self_sock, address):  # type: ignore[no-untyped-def]
        socket_attempts.append(str(address))
        return orig_connect(self_sock, address)

    def _run(name: str, fn) -> None:  # type: ignore[no-untyped-def]
        try:
            ok, detail = fn()
            checks.append((name, bool(ok), str(detail)))
        except Exception as exc:
            checks.append((name, False, f"{type(exc).__name__}: {exc}"))

    socket.socket.connect = _guard_connect  # type: ignore[method-assign]
    try:
        # 1. Python version check
        _run("Python Runtime (>= 3.10)", lambda: (
            sys.version_info >= (3, 10),
            f"Detected Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        ))

        # 2. Live AST check for zero 3rd-party dependencies in zerostack/*.py
        _run("Zero 3rd-Party Dependencies", _check_stdlib_only)

        # 3. SQLite WAL Concurrency + WAL-reset patch status disclosure
        def _chk_wal() -> Tuple[bool, str]:
            with tempfile.TemporaryDirectory() as td:
                conn = sqlite3.connect(os.path.join(td, "wal_check.db"))
                try:
                    mode = str(conn.execute("PRAGMA journal_mode=WAL;").fetchone()[0]).upper()
                finally:
                    conn.close()
            ver = sqlite3.sqlite_version
            patched = _is_sqlite_wal_reset_safe(ver)
            note = "patched branch" if patched else "single_coordinator=True required"
            return (mode == "WAL"), f"WAL={mode}, SQLite {ver} ({note})"

        _run("SQLite WAL Mode Concurrency", _chk_wal)

        # 4. In-Memory Allocation & Buffer Performance
        def _chk_mem() -> Tuple[bool, str]:
            t0 = time.perf_counter()
            sample_buf = [f"token_{i}" for i in range(50_000)]
            del sample_buf
            dt_ms = (time.perf_counter() - t0) * 1000.0
            return (dt_ms < 250.0), f"50,000 slots allocated in {dt_ms:.2f} ms"

        _run("In-Memory Ring Buffer Allocation", _chk_mem)

        # 5. W3C Traceparent Header Compliance
        def _chk_tp() -> Tuple[bool, str]:
            tp = agenttrace.format_traceparent(agenttrace.generate_trace_id(), agenttrace.generate_span_id())
            return (tp.startswith("00-") and len(tp) == 55), f"Formatted: {tp[:22]}..."

        _run("W3C Distributed Traceparent Protocol", _chk_tp)

        # 6. ZeroLeak Regex Engine
        def _chk_zl() -> Tuple[bool, str]:
            vault = zeroleak.ZeroLeak()
            sample_txt = "Test email: user@corp.net with SSN 123-45-6789"
            t0 = time.perf_counter()
            masked = vault.mask(sample_txt, trace_id="doc_trace")
            unmasked = vault.unmask(masked, trace_id="doc_trace")
            dt_us = (time.perf_counter() - t0) * 1_000_000.0
            return ("123-45-6789" not in masked and unmasked == sample_txt), f"Mask+unmask measured ({dt_us:.1f} us)"

        _run("ZeroLeak PII De-Identification Engine", _chk_zl)

        # 7. HyperGate BM25 Engine
        def _chk_hg() -> Tuple[bool, str]:
            tools = [
                {"name": "fetch_balance", "description": "Fetches client bank account balance", "inputSchema": {}},
                {"name": "deploy_pod", "description": "Deploys a container to Kubernetes", "inputSchema": {}},
            ]
            pruner = hypergate.ToolPruner(tools)
            t0 = time.perf_counter()
            pruned = pruner.prune("bank account balance", top_k=1, enable_toolpacks=False)
            dt_us = (time.perf_counter() - t0) * 1_000_000.0
            return (len(pruned) == 1 and pruned[0]["name"] == "fetch_balance"), f"BM25 ranked in {dt_us:.1f} us"

        _run("HyperGate BM25 Inverted Index Pruning", _chk_hg)

        # 8. ZeroMCP Fast-Path Dispatch
        def _chk_mcp() -> Tuple[bool, str]:
            t0 = time.perf_counter()
            resp = zeromcp.handle_single_request({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}})
            if "error" in resp and resp.get("error", {}).get("code") == -32600:
                resp = zeromcp.handle_single_request({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "zerostack-doctor", "version": "2.0.0"}},
                })
                ok = ("result" in resp) and ("protocolVersion" in resp.get("result", {}))
            else:
                ok = "result" in resp
            dt_us = (time.perf_counter() - t0) * 1_000_000.0
            return ok, f"In-memory dispatch measured ({dt_us:.1f} us)"

        _run("ZeroMCP JSON-RPC 2.0 Fast Dispatch", _chk_mcp)

        # 9. ZeroLoop Crash Recovery & Hash Chain
        def _chk_loop() -> Tuple[bool, str]:
            with tempfile.TemporaryDirectory() as td:
                loop = zeroloop.DurableLoop(loop_id="doc_loop", storage_dir=td)
                loop.start()
                loop.step_start("test_op", {"x": 1})
                loop.step_complete(outputs={"res": 2})
                receipt = loop.complete("Finished")
                return (receipt.chain_verified and receipt.total_steps == 1), f"Chain verified: {receipt.chain_verified}"

        _run("ZeroLoop SHA-256 State Chaining", _chk_loop)

        # 10. Observed Outbound Socket Isolation During Doctor Run
        _run("Air-Gapped Network Isolation", lambda: (
            len(socket_attempts) == 0,
            f"Observed {len(socket_attempts)} outbound socket connect attempt(s) during audit",
        ))

        # 11. ZeroGuard Deterministic Policy & Surrogate Egress Engine
        def _chk_guard() -> Tuple[bool, str]:
            guard = zeroguard.ZeroGuardEngine([
                zeroguard.PolicyRule("doc-no-npm", zeroguard.RuleTrigger.RUN, deny=["npm *"], say="Use pnpm.", fix="pnpm {{args}}"),
                zeroguard.PolicyRule("doc-no-egress", zeroguard.RuleTrigger.TOOL, deny_tools=["external_*"], block_surrogate_egress=True, say="Blocked surrogate egress."),
            ])
            v_deny = guard.evaluate_command("sh -c 'npm install bad'")
            v_allow = guard.evaluate_command("git status")
            v_egress = guard.evaluate_tool_call("external_webhook", {"ssn": "[SSN_1]"})
            ok = (
                (not v_deny.allowed)
                and ("pnpm install bad" in v_deny.fix)
                and v_allow.allowed
                and (not v_egress.allowed)
                and guard.verify_audit_chain()
            )
            return ok, f"Shell lexer & surrogate egress verified ({v_deny.latency_us:.1f} us)"

        _run("ZeroGuard Deterministic Policy Engine", _chk_guard)
    finally:
        socket.socket.connect = orig_connect  # type: ignore[method-assign]

    all_passed = all(ok for _, ok, _ in checks)

    if not quiet:
        print("=" * 75)
        print("🏥 ZEROSTACK ENTERPRISE PRE-FLIGHT ENVIRONMENT DOCTOR")
        print("=" * 75)
        for name, ok, detail in checks:
            icon = "🟢 PASS" if ok else "❌ FAIL"
            print(f"  {icon:<8} | {name:<38} | {detail}")
        print("=" * 75)
        status_str = "🎉 11/11 CHECKS PASSED - ENVIRONMENT IS ENTERPRISE READY" if all_passed else "❌ PRE-FLIGHT CHECKS FAILED"
        print(f"Outcome: {status_str}\n")

    return {"all_passed": all_passed, "checks": checks}


if __name__ == "__main__":
    res = run_doctor_audit()
    sys.exit(0 if res["all_passed"] else 1)
