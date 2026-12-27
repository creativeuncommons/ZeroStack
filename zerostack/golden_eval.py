#!/usr/bin/env python3
"""
ZeroStack v2.0 — Golden Eval CI Gate (`zerostack eval capture/run`, R1 Hardened)
================================================================================
Pure Python standard library implementation for ADR-018 Gate G4:
- `capture_golden_case()` / `save_golden_suite()`: recursively sanitizes strings,
  dict keys, and metadata via `ZeroLeak` (rejecting unsupported types, key collisions,
  and invalid maskers), seals with RFC 8785 JCS SHA-256 `fixture_sha256`, and writes
  atomically via temp-file + `os.replace()`.
- `run_golden_eval_suite()`: verifies `fixture_sha256` (plus optional external
  `expected_sha256` pin) AND full suite schema BEFORE executing any evaluator, enforces
  strict exit codes:
  * `0`: PASS (valid non-empty suite satisfying strict criteria)
  * `1`: FAIL (valid execution with regression or pass-rate below threshold)
  * `2`: ERROR (tampered/missing digest, invalid schema, bad threshold, unknown evaluator,
         or evaluator exception)
- `write_junit_xml()` strips XML 1.0 illegal control characters and reconciles counts.

Zero third-party dependencies: 100% Python standard library.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
import time
import xml.sax.saxutils as saxutils
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroleak  # noqa: F401
from zeromcp_jcs import jcs_sha256, parse_json_strict

_XML_INVALID_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ufffe\uffff]")


@dataclass(frozen=True)
class EvalCaseResult:
    case_id: str
    evaluator: str
    critical: bool
    passed: bool
    message: str
    elapsed_ms: float


@dataclass(frozen=True)
class EvalSuiteReport:
    suite_name: str
    total: int
    passed_count: int
    failed_count: int
    critical_failures: int
    pass_rate: float
    exit_code: int  # 0=PASS, 1=FAIL, 2=ERROR
    fixture_sha256: str
    results: Tuple[EvalCaseResult, ...] = ()
    error_message: str = ""


def _xml_safe(s: Any) -> str:
    return _XML_INVALID_RE.sub("", str(s))


def _default_masker() -> Any:
    from zeroleak_v2 import ThreeRepMasker
    return ThreeRepMasker(zeroleak.ZeroLeak())


def _mask_str(val: str, masker: Any, trace_id: str) -> str:
    fn = getattr(masker, "mask", None)
    if not callable(fn):
        raise ValueError("masker must implement a callable .mask(text, trace_id) method")
    res = fn(val, trace_id)
    out = getattr(res, "redacted_transport", None)
    if type(out) is not str:
        raise ValueError("masker.mask() must return an object with string .redacted_transport")
    return out


def _sanitize_recursive(val: Any, masker: Any, trace_id: str) -> Any:
    if val is None or type(val) is bool:
        return val
    if type(val) is float:
        if not math.isfinite(val):
            raise ValueError("Non-finite float forbidden in golden eval fixture")
        if abs(val) >= 100_000_000.0:
            s = f"{val:.0f}" if val.is_integer() else repr(val)
            if _mask_str(s, masker, trace_id) != s:
                raise ValueError("Float literal contains detectable PII; store as sanitized string")
        return val
    if type(val) is int:
        raw_s = str(abs(val))
        if _mask_str(raw_s, masker, trace_id) != raw_s:
            raise ValueError("Numeric literal contains detectable PII; store as sanitized string")
        return val
    if type(val) is str:
        return _mask_str(val, masker, trace_id)
    if type(val) is list:
        return [_sanitize_recursive(x, masker, trace_id) for x in val]
    if type(val) is dict:
        out: Dict[str, Any] = {}
        for k, v in val.items():
            if type(k) is not str:
                raise ValueError("Dictionary keys in golden eval fixtures must be strings")
            mk = _mask_str(k, masker, trace_id)
            if mk in out:
                raise ValueError(f"Dictionary key collision after sanitization: {mk!r}")
            out[mk] = _sanitize_recursive(v, masker, trace_id)
        return out
    raise ValueError(f"Unsupported value type in golden eval fixture: {type(val).__name__}")


def capture_golden_case(
    *,
    case_id: str,
    evaluator: str,
    input_data: Mapping[str, Any],
    expected: Mapping[str, Any],
    critical: bool = True,
    masker: Optional[Any] = None,
    synthetic: bool = False,
) -> Dict[str, Any]:
    """Builds a sanitized golden eval case using ZeroLeak masking."""
    if type(case_id) is not str or not case_id.strip():
        raise ValueError("case_id must be a non-empty string")
    if type(evaluator) is not str or evaluator not in _BUILTIN_EVALUATORS:
        raise ValueError(f"Unknown evaluator: {evaluator!r}")
    if type(critical) is not bool:
        raise ValueError("critical must be a strict bool")
    if type(synthetic) is not bool:
        raise ValueError("synthetic must be a strict bool")
    if not isinstance(input_data, Mapping) or not isinstance(expected, Mapping):
        raise ValueError("input_data and expected must be dicts")

    eff_masker = masker if masker is not None else _default_masker()
    tid = f"eval-cap-{case_id}"
    safe_id = _mask_str(case_id, eff_masker, tid)
    if safe_id != case_id:
        raise ValueError("case_id contains detectable PII; use a neutral identifier")

    if evaluator == "zeroleak_redact":
        if not synthetic:
            raise ValueError(
                "zeroleak_redact fixtures require synthetic=True so raw PII is never captured into eval suites"
            )
        mnc = expected.get("must_not_contain")
        if type(mnc) is not list or not mnc or not all(type(x) is str and x for x in mnc):
            raise ValueError("zeroleak_redact expected.must_not_contain must be a non-empty list of strings")
        return {
            "id": safe_id,
            "evaluator": evaluator,
            "critical": critical,
            "synthetic": True,
            "input": dict(input_data),
            "expected": dict(expected),
        }

    return {
        "id": safe_id,
        "evaluator": evaluator,
        "critical": critical,
        "input": _sanitize_recursive(dict(input_data), eff_masker, tid),
        "expected": _sanitize_recursive(dict(expected), eff_masker, tid),
    }


_ALLOWED_SUITE_KEYS = frozenset({"schema_version", "suite_name", "cases"})
_ALLOWED_CASE_KEYS = frozenset({"id", "evaluator", "critical", "synthetic", "input", "expected"})


def _validate_case_payload(ev: str, cid: str, inp: Mapping[str, Any], exp: Mapping[str, Any], synthetic: bool) -> None:
    if ev == "zeroleak_redact":
        if not synthetic:
            raise ValueError(f"Case {cid!r} zeroleak_redact requires synthetic=True")
        if "text" not in inp or type(inp["text"]) is not str:
            raise ValueError(f"Case {cid!r} zeroleak_redact input.text must be a string")
        mnc = exp.get("must_not_contain")
        if type(mnc) is not list or not mnc or not all(type(x) is str and x for x in mnc):
            raise ValueError(f"Case {cid!r} zeroleak_redact expected.must_not_contain must be a non-empty list of strings")
    elif ev == "sql_readonly":
        if "sql" not in inp or type(inp["sql"]) is not str:
            raise ValueError(f"Case {cid!r} sql_readonly input.sql must be a string")
        if "allowed" not in exp or type(exp["allowed"]) is not bool:
            raise ValueError(f"Case {cid!r} sql_readonly expected.allowed must be a strict bool")
        if "allow_show" in inp and type(inp["allow_show"]) is not bool:
            raise ValueError(f"Case {cid!r} sql_readonly input.allow_show must be a strict bool")
    elif ev == "exact_match":
        if "value" not in inp or "value" not in exp:
            raise ValueError(f"Case {cid!r} exact_match requires 'value' in both input and expected")
    elif ev == "budget_ceil":
        for k in ("tokens", "price_per_1m_micro_usd"):
            v = inp.get(k)
            if not (type(v) is int or (type(v) is str and re.fullmatch(r"0|-?[1-9][0-9]*", v))):
                raise ValueError(f"Case {cid!r} budget_ceil input.{k} must be an int or canonical decimal string")


def seal_golden_suite(suite_name: str, cases: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    if type(suite_name) is not str or not suite_name.strip():
        raise ValueError("suite_name must be a non-empty string")
    if not cases:
        raise ValueError("Golden eval suite must contain at least one case")
    eff_masker = _default_masker()
    if _mask_str(suite_name, eff_masker, "eval-suite-name") != suite_name:
        raise ValueError("suite_name contains detectable PII; use a neutral identifier")
    body = {
        "schema_version": 1,
        "suite_name": suite_name,
        "cases": [dict(c) for c in cases],
    }
    _validate_suite_schema(body, known_evaluators=_BUILTIN_EVALUATORS.keys())
    # Enforce sanitization at seal boundary for ALL non-synthetic cases
    for c in body["cases"]:
        if c.get("synthetic") is True and c.get("evaluator") == "zeroleak_redact":
            continue
        tid = f"eval-seal-{c['id']}"
        if _sanitize_recursive(c["input"], eff_masker, tid) != c["input"]:
            raise ValueError(f"Case {c['id']!r} input contains unsanitized PII; capture via capture_golden_case()")
        if _sanitize_recursive(c["expected"], eff_masker, tid) != c["expected"]:
            raise ValueError(f"Case {c['id']!r} expected contains unsanitized PII; capture via capture_golden_case()")
    digest = jcs_sha256(body)
    out = dict(body)
    out["fixture_sha256"] = digest
    return out


def save_golden_suite(path: str | Path, suite_name: str, cases: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    sealed = seal_golden_suite(suite_name, cases)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(sealed, indent=2, sort_keys=True, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, p)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return sealed


def _json_strict_equal(a: Any, b: Any) -> bool:
    """Compares values strictly over canonical RFC 8785 JCS form so equal digests ALWAYS match."""
    from zeromcp_jcs import jcs_dumps
    return jcs_dumps(a) == jcs_dumps(b)


def _eval_sql_readonly(inp: Mapping[str, Any], exp: Mapping[str, Any]) -> Tuple[bool, str]:
    from enterprise_sql_connector import SQLValidationError, validate_readonly_sql
    if "sql" not in inp or type(inp["sql"]) is not str:
        raise ValueError("sql_readonly input.sql must be a string")
    if "allowed" not in exp or type(exp["allowed"]) is not bool:
        raise ValueError("sql_readonly expected.allowed must be a strict bool")
    allow_show = inp.get("allow_show", False)
    if type(allow_show) is not bool:
        raise ValueError("sql_readonly input.allow_show must be a strict bool")
    try:
        validate_readonly_sql(inp["sql"], dialect=str(inp.get("dialect", "postgres")), allow_show=allow_show)
        ok = True
        code = ""
    except SQLValidationError as exc:
        ok = False
        code = exc.code
    want_ok = exp["allowed"]
    if ok != want_ok:
        return False, f"expected allowed={want_ok}, got {ok} ({code})"
    return True, "ok"


def _eval_zeroleak_redact(inp: Mapping[str, Any], exp: Mapping[str, Any]) -> Tuple[bool, str]:
    if "text" not in inp or type(inp["text"]) is not str:
        raise ValueError("zeroleak_redact input.text must be a string")
    mnc = exp.get("must_not_contain")
    if type(mnc) is not list or not mnc or not all(type(x) is str and x for x in mnc):
        raise ValueError("zeroleak_redact expected.must_not_contain must be a non-empty list of strings")
    m = _default_masker()
    res = m.mask(inp["text"], f"eval-zlk-{inp.get('trace', 't')}")
    redacted = res.redacted_transport
    for forbidden in mnc:
        if forbidden in redacted:
            return False, "redacted output leaked forbidden substring"
    return True, "ok"


def _eval_budget_ceil(inp: Mapping[str, Any], exp: Mapping[str, Any]) -> Tuple[bool, str]:
    from budget_v2 import BudgetError, ceil_micro_usd
    def _parse_i64(v: Any, label: str) -> int:
        if type(v) is int:
            return v
        if type(v) is str and re.fullmatch(r"0|-?[1-9][0-9]*", v):
            return int(v)
        raise ValueError(f"{label} must be an int or canonical decimal string")
    tokens = _parse_i64(inp.get("tokens"), "input.tokens")
    price = _parse_i64(inp.get("price_per_1m_micro_usd"), "input.price_per_1m_micro_usd")
    try:
        got = ceil_micro_usd(tokens, price)
        if "error_code" in exp and "micro_usd" not in exp:
            return False, f"expected error_code={exp['error_code']}, got value={got}"
        want = _parse_i64(exp.get("micro_usd"), "expected.micro_usd")
        return (got == want), f"got={got}, expected={want}"
    except BudgetError as exc:
        want_err = exp.get("error_code")
        return (exc.code == want_err), f"got_err={exc.code}, expected={want_err}"


def _eval_exact_match(inp: Mapping[str, Any], exp: Mapping[str, Any]) -> Tuple[bool, str]:
    if "value" not in inp or "value" not in exp:
        raise ValueError("exact_match requires 'value' in both input and expected")
    return _json_strict_equal(inp["value"], exp["value"]), "strict json value comparison"


_BUILTIN_EVALUATORS: Dict[str, Callable[[Mapping[str, Any], Mapping[str, Any]], Tuple[bool, str]]] = {
    "sql_readonly": _eval_sql_readonly,
    "zeroleak_redact": _eval_zeroleak_redact,
    "budget_ceil": _eval_budget_ceil,
    "exact_match": _eval_exact_match,
}


def _validate_suite_schema(data: Mapping[str, Any], *, known_evaluators: Any) -> List[Mapping[str, Any]]:
    extra_top = set(data.keys()) - _ALLOWED_SUITE_KEYS
    if extra_top:
        raise ValueError(f"Unexpected suite keys: {sorted(extra_top)}")
    if data.get("schema_version") != 1 or type(data.get("schema_version")) is not int:
        raise ValueError("Unsupported or missing schema_version (expected integer 1)")
    sname = data.get("suite_name")
    if type(sname) is not str or not sname.strip():
        raise ValueError("suite_name must be a non-empty string")
    cases = data.get("cases")
    if type(cases) is not list or not cases:
        raise ValueError("cases must be a non-empty list")
    seen_ids = set()
    for i, c in enumerate(cases):
        if type(c) is not dict:
            raise ValueError(f"Case #{i} must be an object")
        extra_c = set(c.keys()) - _ALLOWED_CASE_KEYS
        if extra_c:
            raise ValueError(f"Case #{i} has unexpected keys: {sorted(extra_c)}")
        cid = c.get("id")
        ev = c.get("evaluator")
        crit = c.get("critical", True)
        syn = c.get("synthetic", False)
        if type(cid) is not str or not cid.strip():
            raise ValueError(f"Case #{i} missing valid string id")
        if cid in seen_ids:
            raise ValueError(f"Duplicate case id: {cid!r}")
        seen_ids.add(cid)
        if type(ev) is not str or ev not in known_evaluators:
            raise ValueError(f"Case {cid!r} has unknown evaluator: {ev!r}")
        if type(crit) is not bool:
            raise ValueError(f"Case {cid!r} critical must be a strict bool")
        if type(syn) is not bool:
            raise ValueError(f"Case {cid!r} synthetic must be a strict bool")
        if type(c.get("input")) is not dict or type(c.get("expected")) is not dict:
            raise ValueError(f"Case {cid!r} input and expected must be objects")
        _validate_case_payload(ev, cid, c["input"], c["expected"], syn)
    return cases


def verify_and_load_golden_suite(
    suite_path: str | Path,
    *,
    expected_sha256: Optional[str] = None,
    known_evaluators: Optional[Any] = None,
) -> Dict[str, Any]:
    """Verifies digest + optional external pin + full schema before returning parsed suite."""
    p = Path(suite_path)
    if not p.exists():
        raise ValueError(f"Suite file not found: {p.name}")
    data = parse_json_strict(p.read_text(encoding="utf-8"))
    if type(data) is not dict or "fixture_sha256" not in data:
        raise ValueError("Missing required suite keys")
    recorded_sha = data["fixture_sha256"]
    if type(recorded_sha) is not str or len(recorded_sha) != 64:
        raise ValueError("fixture_sha256 must be a 64-char hex string")
    unsigned = {k: v for k, v in data.items() if k != "fixture_sha256"}
    computed_sha = jcs_sha256(unsigned)
    if recorded_sha != computed_sha:
        raise ValueError("fixture_sha256 mismatch (suite tampered or corrupted)")
    if expected_sha256 is not None and recorded_sha != expected_sha256:
        raise ValueError("fixture_sha256 does not match external expected_sha256 pin")
    _validate_suite_schema(unsigned, known_evaluators=known_evaluators or _BUILTIN_EVALUATORS.keys())
    return data


def write_junit_xml(report: EvalSuiteReport, out_path: str | Path) -> None:
    is_err = report.exit_code == 2
    tests_cnt = max(report.total, 1 if is_err else 0)
    lines: List[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f'<testsuite name={saxutils.quoteattr(_xml_safe(report.suite_name))} '
            f'tests="{tests_cnt}" failures="{report.failed_count}" '
            f'errors="{1 if is_err else 0}">'
        ),
    ]
    if is_err and report.error_message:
        lines.append(
            f'  <testcase name="suite_integrity">'
            f'<error message={saxutils.quoteattr(_xml_safe(report.error_message))}/></testcase>'
        )
    for r in report.results:
        time_s = f"{r.elapsed_ms / 1000.0:.6f}"
        if r.passed:
            lines.append(
                f'  <testcase classname={saxutils.quoteattr(_xml_safe(r.evaluator))} '
                f'name={saxutils.quoteattr(_xml_safe(r.case_id))} time="{time_s}"/>'
            )
        else:
            lines.append(
                f'  <testcase classname={saxutils.quoteattr(_xml_safe(r.evaluator))} '
                f'name={saxutils.quoteattr(_xml_safe(r.case_id))} time="{time_s}">'
                f'<failure message={saxutils.quoteattr(_xml_safe(r.message))}/></testcase>'
            )
    lines.append("</testsuite>")
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_golden_eval_suite(
    suite_path: str | Path,
    *,
    strict: bool = True,
    min_pass_rate: float = 1.0,
    expected_sha256: Optional[str] = None,
    evaluators: Optional[Mapping[str, Callable[[Mapping[str, Any], Mapping[str, Any]], Tuple[bool, str]]]] = None,
    junit_xml_path: Optional[str | Path] = None,
) -> EvalSuiteReport:
    def _err_report(name: str, msg: str, sha: str = "") -> EvalSuiteReport:
        rep = EvalSuiteReport(name, 0, 0, 0, 0, 0.0, 2, sha, (), msg)
        if junit_xml_path:
            try:
                write_junit_xml(rep, junit_xml_path)
            except Exception:
                pass
        return rep

    if isinstance(min_pass_rate, bool) or not isinstance(min_pass_rate, (int, float)) or not math.isfinite(min_pass_rate) or not (0.0 <= float(min_pass_rate) <= 1.0):
        return _err_report("invalid-config", "min_pass_rate must be a finite number within [0.0, 1.0]")

    ev_map = dict(_BUILTIN_EVALUATORS)
    if evaluators:
        for k, fn in evaluators.items():
            if k in _BUILTIN_EVALUATORS:
                return _err_report("invalid-config", f"Cannot override built-in evaluator: {k!r}")
            if not callable(fn):
                return _err_report("invalid-config", f"Custom evaluator {k!r} is not callable")
            ev_map[k] = fn

    try:
        data = verify_and_load_golden_suite(
            suite_path, expected_sha256=expected_sha256, known_evaluators=ev_map.keys()
        )
    except Exception as exc:
        return _err_report("invalid", f"Invalid golden eval suite: {exc}")

    cases = data["cases"]
    recorded_sha = data["fixture_sha256"]
    results: List[EvalCaseResult] = []
    crit_fail = 0
    exec_error = ""
    for c in cases:
        t0 = time.perf_counter()
        cid = c["id"]
        ev_name = c["evaluator"]
        crit = c.get("critical", True)
        fn = ev_map[ev_name]
        try:
            out = fn(c["input"], c["expected"])
            if type(out) is not tuple or len(out) != 2 or type(out[0]) is not bool:
                raise TypeError("Evaluator must return (bool, str)")
            ok, msg = out[0], str(out[1])
        except Exception as exc:
            exec_error = f"Case {cid!r} evaluator error: {type(exc).__name__}"
            return _err_report(str(data["suite_name"]), exec_error, recorded_sha)
        elapsed = (time.perf_counter() - t0) * 1000.0
        if not ok and crit:
            crit_fail += 1
        results.append(EvalCaseResult(cid, ev_name, crit, ok, msg, elapsed))

    total = len(results)
    passed_cnt = sum(1 for r in results if r.passed)
    failed_cnt = total - passed_cnt
    rate = passed_cnt / total
    if strict and (crit_fail > 0 or rate < float(min_pass_rate)):
        code = 1
    elif not strict and rate < float(min_pass_rate):
        code = 1
    else:
        code = 0

    rep = EvalSuiteReport(
        suite_name=str(data["suite_name"]),
        total=total,
        passed_count=passed_cnt,
        failed_count=failed_cnt,
        critical_failures=crit_fail,
        pass_rate=rate,
        exit_code=code,
        fixture_sha256=recorded_sha,
        results=tuple(results),
    )
    if junit_xml_path:
        try:
            write_junit_xml(rep, junit_xml_path)
        except Exception as exc:
            return _err_report(rep.suite_name, f"Failed writing JUnit XML: {type(exc).__name__}", recorded_sha)
    return rep


__all__ = [
    "EvalCaseResult",
    "EvalSuiteReport",
    "capture_golden_case",
    "seal_golden_suite",
    "save_golden_suite",
    "verify_and_load_golden_suite",
    "write_junit_xml",
    "run_golden_eval_suite",
]
