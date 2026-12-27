"""
ZeroStack Unified Command Line Interface
========================================
Enterprise CLI commands:
- `zerostack doctor`: Runs 11-point host environment pre-flight audit.
- `zerostack check`: Executes full conformance and drift gate.
- `zerostack stress`: Executes Phase 6 high-concurrency stress suite.
- `zerostack guard`: Delegates to ZeroGuard (`lint`, `try`, `approve`, `check`).
- `zerostack eval`: Captures sanitized golden eval fixtures or executes CI gates (`capture`, `run`).
- `zerostack version`: Displays package version and member package manifest.

Zero external dependencies: 100% Python standard library.
"""

import sys
import argparse
import unittest
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroguard
from zerostack.doctor import run_doctor_audit


def main():
    parser = argparse.ArgumentParser(
        prog="zerostack",
        description="ZeroStack: Zero-Dependency Enterprise Agent Infrastructure"
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # doctor
    subparsers.add_parser("doctor", help="Run 11-point enterprise pre-flight environment audit")

    # check
    check_parser = subparsers.add_parser("check", help="Run full conformance and drift gate")
    check_parser.add_argument("--verbose", action="store_true", help="Verbose test output")

    # stress
    stress_parser = subparsers.add_parser("stress", help="Execute Phase 6 high-concurrency stress test")
    stress_parser.add_argument("--verbose", action="store_true", help="Verbose stress output")

    # guard
    guard_parser = subparsers.add_parser("guard", help="Run ZeroGuard policy linter, dry-run, or diff")
    guard_parser.add_argument("guard_args", nargs=argparse.REMAINDER, help="Arguments passed to ZeroGuard CLI")

    # eval (Gate G4 Golden Eval CI Gate)
    eval_parser = subparsers.add_parser("eval", help="Capture or run sealed Golden Eval CI gate suites")
    eval_sub = eval_parser.add_subparsers(dest="eval_command", help="Eval action")

    eval_cap = eval_sub.add_parser("capture", help="Capture a ZeroLeak-sanitized golden eval case into a sealed suite")
    eval_cap.add_argument("--suite", required=True, help="Output suite JSON file path")
    eval_cap.add_argument("--suite-name", default="golden-eval", help="Suite name when creating a new suite")
    eval_cap.add_argument("--case-id", required=True, help="Unique case identifier")
    eval_cap.add_argument("--evaluator", required=True, choices=["sql_readonly", "zeroleak_redact", "budget_ceil", "exact_match"])
    eval_cap.add_argument("--input-json", default=None, help="JSON object for case input")
    eval_cap.add_argument("--input-file", default=None, help="Path to JSON file containing case input (preferred for sensitive inputs)")
    eval_cap.add_argument("--expected-json", required=True, help="JSON object for expected outcome")
    eval_cap.add_argument("--synthetic", action="store_true", help="Mark fixture synthetic (required for zeroleak_redact)")
    eval_cap.add_argument("--non-critical", action="store_true", help="Mark case non-critical")

    eval_run = eval_sub.add_parser("run", help="Verify fixture digest and run golden eval suite")
    eval_run.add_argument("--suite", required=True, help="Sealed suite JSON file path")
    eval_run.add_argument("--junit-xml", default=None, help="Optional JUnit XML output path")
    eval_run.add_argument("--expected-sha256", default=None, help="Optional external pinned fixture_sha256")
    eval_run.add_argument("--min-pass-rate", type=float, default=1.0, help="Minimum pass rate [0.0..1.0]")
    eval_run.add_argument("--strict", action="store_true", default=True, help="Fail (exit 1) on any critical failure or below min-pass-rate (default)")
    eval_run.add_argument("--no-strict", dest="strict", action="store_false", help="Allow non-critical/threshold-only evaluation")

    # version
    subparsers.add_parser("version", help="Show ZeroStack version and package manifest")

    args = parser.parse_args()

    if args.command == "doctor" or args.command is None:
        if args.command is None and len(sys.argv) > 1:
            parser.print_help()
            sys.exit(1)
        res = run_doctor_audit()
        sys.exit(0 if res["all_passed"] else 1)

    elif args.command == "check":
        import subprocess
        check_script = REPO_ROOT / "scripts" / "zerostack-check"
        cmd = [sys.executable, str(check_script)]
        if args.verbose:
            cmd.append("--verbose")
        ret = subprocess.run(cmd).returncode
        sys.exit(ret)

    elif args.command == "stress":
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromName("tests.test_phase6_stress_and_load.TestPhase6StressAndLoad")
        runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
        res = runner.run(suite)
        sys.exit(0 if res.wasSuccessful() else 1)

    elif args.command == "guard":
        guard_argv = list(args.guard_args)
        if guard_argv and guard_argv[0] == "--":
            guard_argv = guard_argv[1:]
        zeroguard.main(guard_argv)

    elif args.command == "eval":
        import json as _json
        from zerostack.golden_eval import (
            capture_golden_case,
            run_golden_eval_suite,
            save_golden_suite,
            verify_and_load_golden_suite,
        )
        from zeromcp_jcs import parse_json_strict as _parse_strict

        if args.eval_command == "capture":
            try:
                if args.input_file:
                    raw_inp = Path(args.input_file).read_text(encoding="utf-8")
                elif args.input_json is not None:
                    raw_inp = args.input_json
                else:
                    raise ValueError("Provide either --input-file or --input-json")
                inp_obj = _parse_strict(raw_inp)
                exp_obj = _parse_strict(args.expected_json)
                if type(inp_obj) is not dict or type(exp_obj) is not dict:
                    raise ValueError("Input and expected JSON must be objects")
                suite_path = Path(args.suite)
                existing_cases = []
                suite_name = args.suite_name
                if suite_path.exists():
                    # Verify integrity + schema BEFORE appending so tampered suites are NEVER resealed!
                    prev = verify_and_load_golden_suite(suite_path)
                    existing_cases = [c for c in prev["cases"] if str(c.get("id")) != args.case_id]
                    suite_name = str(prev["suite_name"])
                new_case = capture_golden_case(
                    case_id=args.case_id,
                    evaluator=args.evaluator,
                    input_data=inp_obj,
                    expected=exp_obj,
                    critical=not args.non_critical,
                    synthetic=bool(args.synthetic),
                )
                existing_cases.append(new_case)
                sealed = save_golden_suite(suite_path, suite_name, existing_cases)
                print(_json.dumps({
                    "captured": args.case_id,
                    "suite": str(suite_path),
                    "total_cases": len(sealed["cases"]),
                    "fixture_sha256": sealed["fixture_sha256"],
                }, indent=2))
                sys.exit(0)
            except Exception as exc:
                print(_json.dumps({"error": str(exc)}), file=sys.stderr)
                sys.exit(2)

        elif args.eval_command == "run":
            rep = run_golden_eval_suite(
                args.suite,
                strict=bool(args.strict),
                min_pass_rate=float(args.min_pass_rate),
                expected_sha256=args.expected_sha256,
                junit_xml_path=args.junit_xml,
            )
            print(_json.dumps({
                "suite_name": rep.suite_name,
                "total": rep.total,
                "passed": rep.passed_count,
                "failed": rep.failed_count,
                "critical_failures": rep.critical_failures,
                "pass_rate": rep.pass_rate,
                "fixture_sha256": rep.fixture_sha256,
                "exit_code": rep.exit_code,
                "error_message": rep.error_message,
            }, indent=2))
            sys.exit(rep.exit_code)
        else:
            eval_parser.print_help()
            sys.exit(2)

    elif args.command == "version":
        print("ZeroStack v2.0.0-g4 (Enterprise Production Release)")
        print("Governing Ecosystem Packages:")
        print("  - ZeroMCP    v1.0.0-rc1 (MCP 2024-11-05 Fast-Path JSON-RPC 2.0)")
        print("  - ZeroLeak   v1.0.0-rc1 (Sub-millisecond PII Tokenization Vault)")
        print("  - ZeroGuard  v0.1.0     (Deterministic Policy Firewall & Skill Typechecker)")
        print("  - ZeroLoop   v1.0.0-rc1 (Crash-Proof Durable SQLite WAL State Machine)")
        print("  - HyperGate  v0.1.0     (BM25 Tool Pruner & Circuit Breaker Gateway)")
        print("  - AgentTrace v1.0.0-rc1 (W3C Distributed Tracing & OTLP Sinks)")
        print("Runtime Dependencies: 0 (100% Python Standard Library)")
        sys.exit(0)


if __name__ == "__main__":
    main()
