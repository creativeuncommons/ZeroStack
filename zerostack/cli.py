"""
ZeroStack Unified Command Line Interface
========================================
Enterprise CLI commands:
- `zerostack doctor [--json]`: Runs 11-point host environment pre-flight audit.
- `zerostack check`: Executes full conformance and drift gate.
- `zerostack stress`: Executes Phase 6 high-concurrency stress suite.
- `zerostack guard`: Delegates to ZeroGuard (`lint`, `try`, `approve`, `check`).
- `zerostack eval`: Captures sanitized golden eval fixtures or executes CI gates (`capture`, `run`).
- `zerostack init`: Scaffolds secret-free maturity-level configs (`--level 0|1|2|3`).
- `zerostack arb-report`: Generates 7-state Architecture Review Board evidence report.
- `zerostack migrate`: Inspects, upgrades, or safely rolls back SQLite v1.1 -> v2.0 databases.
- `zerostack version [--json]`: Displays package version and member package manifest.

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
    doctor_parser = subparsers.add_parser("doctor", help="Run 11-point enterprise pre-flight environment audit")
    doctor_parser.add_argument("--json", action="store_true", help="Emit stable JSON output")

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

    # init (Gate G5 Graduated Maturity Scaffold)
    init_parser = subparsers.add_parser("init", help="Scaffold secret-free ZeroStack v2.0 config by maturity level")
    init_parser.add_argument("--level", type=int, required=True, choices=[0, 1, 2, 3], help="Maturity level (0..3)")
    init_parser.add_argument("--dir", required=True, help="Target configuration directory")
    init_parser.add_argument("--force", action="store_true", help="Overwrite existing scaffold files")
    init_parser.add_argument("--group-readable", action="store_true", help="Write configs 0o640 (for container bind mounts) instead of 0o600")
    init_parser.add_argument("--json", action="store_true", help="Emit stable JSON output")

    # arb-report (Gate G5 Architecture Review Board Report)
    arb_parser = subparsers.add_parser("arb-report", help="Generate 7-state Architecture Review Board (ARB) evidence report")
    arb_parser.add_argument(
        "--profile",
        default="Solo/Local",
        choices=["Solo/Local", "Private Sidecar (Loopback/UDS)", "Enterprise Multi-Host VPC"],
        help="Deployment profile for readiness evaluation",
    )
    arb_parser.add_argument("--config-dir", default=None, help="Optional config directory containing policy JSONs")
    arb_parser.add_argument("--attestations", default=None, help="Optional JSON file mapping control_id -> external attestation metadata")
    arb_parser.add_argument("--format", dest="fmt", default="json", choices=["json", "markdown"], help="Output format")
    arb_parser.add_argument("--json", action="store_true", help="Alias for --format json")
    arb_parser.add_argument("--out", default=None, help="Optional output file path (written atomically)")
    arb_parser.add_argument("--strict", action="store_true", help="Exit 1 when overall_ready is False")

    # migrate (Gate G5 SQLite v1.1 -> v2.0 Migration & Rollback)
    mig_parser = subparsers.add_parser("migrate", help="Inspect, upgrade, or safely roll back SQLite v1.1 -> v2.0 databases")
    mig_sub = mig_parser.add_subparsers(dest="migrate_command", help="Migration action")

    mig_insp = mig_sub.add_parser("inspect", help="Read-only schema version and integrity inspection")
    mig_insp.add_argument("--db", required=True, help="SQLite database path")
    mig_insp.add_argument("--json", action="store_true", help="Emit stable JSON output")

    mig_up = mig_sub.add_parser("upgrade", help="Upgrade v1.1 SQLite DB additively to v2.0 with online backup")
    mig_up.add_argument("--db", required=True, help="SQLite database path")
    mig_up.add_argument("--backup-dir", default=None, help="Directory for verified pre-migration backup")
    mig_up.add_argument("--single-coordinator", action="store_true", help="Attest single-coordinator deployment for older SQLite")
    mig_up.add_argument("--vendor-backport-attested", action="store_true", help="Attest vendor WAL-reset backport")
    mig_up.add_argument("--json", action="store_true", help="Emit stable JSON output")

    mig_rb = mig_sub.add_parser("rollback", help="Safely revert v2.0 DB to v1.1 (refuses data loss by default)")
    mig_rb.add_argument("--db", required=True, help="SQLite database path")
    mig_rb.add_argument("--backup-path", default=None, help="Backup file path (required with --force-restore-backup)")
    mig_rb.add_argument("--expected-sha256", default=None, help="Optional pinned backup SHA-256")
    mig_rb.add_argument("--force-restore-backup", action="store_true", help="Restore verified backup via SQLite backup API (discards post-upgrade changes)")
    mig_rb.add_argument("--single-coordinator", action="store_true", help="Attest single-coordinator deployment for older SQLite")
    mig_rb.add_argument("--vendor-backport-attested", action="store_true", help="Attest vendor WAL-reset backport")
    mig_rb.add_argument("--json", action="store_true", help="Emit stable JSON output")

    # version
    ver_parser = subparsers.add_parser("version", help="Show ZeroStack version and package manifest")
    ver_parser.add_argument("--json", action="store_true", help="Emit stable JSON output")

    # gateway (Sprint B turnkey loopback/UDS gateway serve)
    gw_parser = subparsers.add_parser("gateway", help="Validate or serve the private loopback/UDS gateway")
    gw_sub = gw_parser.add_subparsers(dest="gateway_command", help="Gateway action")
    gw_serve = gw_sub.add_parser("serve", help="Validate config dir and serve PrivateGatewayV2Server")
    gw_serve.add_argument("--config-dir", required=True, help="ZeroStack config directory")
    gw_serve.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1)")
    gw_serve.add_argument("--port", type=int, default=8787, help="Loopback bind port (default: 8787)")
    gw_serve.add_argument("--unix-socket", default=None, help="Optional 0o600 Unix domain socket path")
    gw_serve.add_argument("--budget-db", default=None, help="Optional BudgetLedgerV2 SQLite DB path (or set ZEROSTACK_POSTGRES_DSN)")
    gw_serve.add_argument("--allow-unbudgeted", action="store_true", help="Allow serving without budget ledger")
    gw_serve.add_argument("--allow-unauth-loopback", action="store_true", help="Allow unauthenticated local loopback mode")
    gw_serve.add_argument("--bind-container", action="store_true", help="Permit non-loopback container bind (requires auth)")
    gw_serve.add_argument("--ca-bundle", default=None, help="Optional custom TLS CA bundle path for corporate proxies")
    gw_serve.add_argument("--disable-sse", action="store_true", help="Disable SSE stream transport")
    gw_serve.add_argument("--validate-only", action="store_true", help="Validate config without binding a socket")
    gw_serve.add_argument("--json", action="store_true", help="Emit stable JSON output")

    args = parser.parse_args()

    if args.command == "doctor" or args.command is None:
        if args.command is None and len(sys.argv) > 1:
            parser.print_help()
            sys.exit(1)
        as_json = bool(getattr(args, "json", False))
        res = run_doctor_audit(quiet=as_json)
        if as_json:
            import json as _json
            print(_json.dumps({
                "zerostack_version": "2.1.0",
                "all_passed": res["all_passed"],
                "checks": [
                    {"name": name, "passed": ok, "detail": detail}
                    for name, ok, detail in res["checks"]
                ],
            }, indent=2))
        sys.exit(0 if res["all_passed"] else 1)

    elif args.command == "check":
        import subprocess
        check_script = REPO_ROOT / "scripts" / "zerostack-check"
        if check_script.is_file():
            cmd = [sys.executable, str(check_script)]
            if args.verbose:
                cmd.append("--verbose")
            ret = subprocess.run(cmd).returncode
            sys.exit(ret)
        # Wheel-safe fallback when installed without repo scripts/
        res = run_doctor_audit(quiet=False)
        sys.exit(0 if res["all_passed"] else 1)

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
        rc = zeroguard.main(guard_argv)
        sys.exit(rc if isinstance(rc, int) else 0)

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

    elif args.command == "init":
        import json as _json
        from zerostack.init_scaffold import InitScaffoldError, scaffold_level
        try:
            res = scaffold_level(args.dir, args.level, force=bool(args.force), group_readable=bool(args.group_readable))
            if args.json:
                print(_json.dumps(res.to_dict(), indent=2))
            else:
                print(f"Scaffolded ZeroStack v2.0 Level {res.level} into {res.target_dir}")
                for fn in res.files_written:
                    print(f"  - {fn}")
                print(f"manifest_sha256: {res.manifest_sha256}")
            sys.exit(0)
        except (InitScaffoldError, ValueError, OSError) as exc:
            err = {"error": str(exc), "code": getattr(exc, "code", "INIT_ERROR")}
            if args.json:
                print(_json.dumps(err, indent=2), file=sys.stderr)
            else:
                print(f"Error: {exc}", file=sys.stderr)
            sys.exit(2)

    elif args.command == "arb-report":
        import json as _json
        import os as _os
        import tempfile as _tempfile
        from zerostack.arb_report import generate_arb_report
        from zeromcp_jcs import parse_json_strict as _parse_strict
        try:
            ext_att = None
            if args.attestations:
                ext_att = _parse_strict(Path(args.attestations).read_text(encoding="utf-8"))
                if type(ext_att) is not dict:
                    raise ValueError("--attestations JSON must be an object mapping control_id -> metadata")
            report = generate_arb_report(
                deployment_profile=args.profile,
                config_dir=args.config_dir,
                external_attestations=ext_att,
            )
            eff_fmt = "json" if args.json else args.fmt
            rendered = (
                _json.dumps(report.to_dict(), indent=2)
                if eff_fmt == "json"
                else report.render_markdown()
            )
            if args.out:
                out_p = Path(args.out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = _tempfile.mkstemp(prefix=f".{out_p.name}.", dir=str(out_p.parent))
                try:
                    with _os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(rendered + "\n")
                        fh.flush()
                        _os.fsync(fh.fileno())
                    _os.replace(tmp_name, out_p)
                except BaseException:
                    try:
                        _os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
            else:
                print(rendered)
            if args.strict and not report.overall_ready:
                sys.exit(1)
            sys.exit(0)
        except Exception as exc:
            print(_json.dumps({"error": str(exc)}), file=sys.stderr)
            sys.exit(2)

    elif args.command == "migrate":
        import json as _json
        from zerostack.migration_v2 import (
            MigrationError,
            inspect_schema_version,
            rollback_v2_to_v1,
            upgrade_v1_to_v2,
        )
        try:
            if args.migrate_command == "inspect":
                info = inspect_schema_version(args.db)
                if args.json:
                    print(_json.dumps(info, indent=2))
                else:
                    print(f"schema_version={info['schema_version']} integrity_ok={info['integrity_ok']} tables={len(info['tables'])}")
                bad_schema = info["schema_version"] in ("incompatible", "partial_v2") or bool(info.get("schema_errors"))
                sys.exit(0 if (info["integrity_ok"] and not bad_schema) else 1)
            elif args.migrate_command == "upgrade":
                rec = upgrade_v1_to_v2(
                    args.db,
                    backup_dir=args.backup_dir,
                    single_coordinator=bool(args.single_coordinator),
                    vendor_backport_attested=bool(args.vendor_backport_attested),
                )
                if args.json:
                    print(_json.dumps(rec.to_dict(), indent=2))
                else:
                    print(
                        f"upgraded={rec.from_version}->{rec.to_version} "
                        f"already_migrated={rec.already_migrated} backup_sha256={rec.backup_sha256}"
                    )
                sys.exit(0 if rec.integrity_ok else 1)
            elif args.migrate_command == "rollback":
                rec = rollback_v2_to_v1(
                    args.db,
                    backup_path=args.backup_path,
                    expected_backup_sha256=args.expected_sha256,
                    force_restore_backup=bool(args.force_restore_backup),
                    single_coordinator=bool(args.single_coordinator),
                    vendor_backport_attested=bool(args.vendor_backport_attested),
                )
                if args.json:
                    print(_json.dumps(rec.to_dict(), indent=2))
                else:
                    print(f"rollback mode={rec.mode} integrity_ok={rec.integrity_ok}")
                sys.exit(0 if rec.integrity_ok else 1)
            else:
                mig_parser.print_help()
                sys.exit(2)
        except MigrationError as exc:
            err = {"code": exc.code, "error": exc.message}
            print(_json.dumps(err, indent=2), file=sys.stderr)
            sys.exit(1 if exc.code == "MIGRATION_DATA_LOSS_REFUSED" else 2)
        except Exception as exc:
            print(_json.dumps({"error": str(exc)}), file=sys.stderr)
            sys.exit(2)

    elif args.command == "gateway":
        import json as _json
        from zerostack.gateway_runner import build_gateway_from_config_dir, serve_gateway
        if args.gateway_command != "serve":
            gw_parser.print_help()
            sys.exit(2)
        try:
            disp, val = build_gateway_from_config_dir(
                args.config_dir,
                host=args.host,
                port=args.port,
                unix_socket=args.unix_socket,
                budget_db=args.budget_db,
                allow_unbudgeted=bool(args.allow_unbudgeted),
                allow_unauth_loopback=bool(args.allow_unauth_loopback),
                bind_container=bool(args.bind_container),
                ca_bundle=args.ca_bundle,
                enable_sse=not bool(args.disable_sse),
                validate_only=bool(args.validate_only),
            )
            if args.validate_only:
                if args.json:
                    print(_json.dumps(val.to_dict(), indent=2))
                else:
                    print(f"gateway_ready={val.ready} routes={val.routes_loaded} egress_rules={val.egress_rules_loaded} auth={val.auth_enabled} sse={val.sse_enabled} postgres={val.postgres_enabled}")
                    for err in val.errors:
                        print(f"  ERROR: {err}", file=sys.stderr)
                    for warn in val.warnings:
                        print(f"  WARN: {warn}", file=sys.stderr)
                sys.exit(0 if val.ready else 1)
            if not val.ready or disp is None:
                if args.json:
                    print(_json.dumps(val.to_dict(), indent=2))
                else:
                    for err in val.errors:
                        print(f"ERROR: {err}", file=sys.stderr)
                sys.exit(1)
            serve_gateway(
                args.config_dir,
                host=args.host,
                port=args.port,
                unix_socket=args.unix_socket,
                budget_db=args.budget_db,
                allow_unbudgeted=bool(args.allow_unbudgeted),
                allow_unauth_loopback=bool(args.allow_unauth_loopback),
                bind_container=bool(args.bind_container),
                ca_bundle=args.ca_bundle,
                enable_sse=not bool(args.disable_sse),
                prebuilt_dispatcher=disp,
                prebuilt_validation=val,
            )
            sys.exit(0)
        except Exception as exc:
            print(_json.dumps({"error": str(exc)}), file=sys.stderr)
            sys.exit(2)

    elif args.command == "version":
        manifest = {
            "name": "ZeroStack",
            "version": "2.1.0",
            "release_channel": "Enterprise GA Release",
            "runtime_dependencies": 0,
            "packages": {
                "ZeroMCP": "2.1.0",
                "ZeroLeak": "2.1.0",
                "ZeroGuard": "2.1.0",
                "ZeroLoop": "2.1.0",
                "HyperGate": "2.1.0",
                "AgentTrace": "2.1.0",
            },
        }
        if args.json:
            import json as _json
            print(_json.dumps(manifest, indent=2))
        else:
            print("ZeroStack v2.1.0 (Enterprise GA Release)")
            print("Governing Ecosystem Packages:")
            print("  - ZeroMCP    v2.1.0 (MCP 2024-11-05 Fast-Path JSON-RPC 2.0)")
            print("  - ZeroLeak   v2.1.0 (Sub-millisecond PII Tokenization Vault)")
            print("  - ZeroGuard  v2.1.0 (Deterministic Policy Firewall & Skill Typechecker)")
            print("  - ZeroLoop   v2.1.0 (Crash-Proof Durable SQLite WAL State Machine)")
            print("  - HyperGate  v2.1.0 (BM25 Tool Pruner, Pinned SSE & Cloud Auth Gateway)")
            print("  - AgentTrace v2.1.0 (W3C Distributed Tracing & OTLP Sinks)")
            print("Runtime Dependencies: 0 (100% Python Standard Library; optional [enterprise] extras)")
        sys.exit(0)


if __name__ == "__main__":
    main()
