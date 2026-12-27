#!/usr/bin/env python3
"""
ZeroStack v2.0 — Turnkey Loopback/UDS Gateway Runner (`zerostack gateway serve`)
================================================================================
Pure Python standard-library loader that validates a `zerostack init` config dir,
enforces loopback-only / UDS binding fail-closed, rejects unresolved `${ENV_VAR}`
placeholders in active routes/CIDRs, wires `RetentionPolicy`, `EgressPolicy`,
`PinnedEgressHTTPAdapter`, `ThreeRepMasker`, optional `BudgetLedgerV2`, and
pinned SSE streaming (`make_pinned_sse_stream_transport`), and serves
`PrivateGatewayV2Server`.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroleak, hypergate  # noqa: E402
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from egress_policy import EgressPolicy, EgressRule, PinnedEgressHTTPAdapter  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    PrivateGatewayV2Server,
    make_pinned_sse_stream_transport,
)
from budget_v2 import BudgetLedgerV2  # noqa: E402
from zeroleak_v2 import ThreeRepMasker, UNICODE_VERSION_EXPECTED  # noqa: E402

_ENV_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

_DEFAULT_PROVIDER_URLS = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "anthropic": "https://api.anthropic.com/v1/messages",
}


@dataclass(frozen=True)
class GatewayServeValidationResult:
    ready: bool
    config_dir: str
    host: str
    port: int
    unix_socket: Optional[str]
    routes_loaded: int
    egress_rules_loaded: int
    sse_enabled: bool
    budget_enabled: bool
    unresolved_env_vars: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ready": self.ready,
            "config_dir": self.config_dir,
            "host": self.host,
            "port": self.port,
            "unix_socket": self.unix_socket,
            "routes_loaded": self.routes_loaded,
            "egress_rules_loaded": self.egress_rules_loaded,
            "sse_enabled": self.sse_enabled,
            "budget_enabled": self.budget_enabled,
            "unresolved_env_vars": list(self.unresolved_env_vars),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


def is_loopback_host(host: str) -> bool:
    """Return True iff `host` is a strict loopback literal (`127.0.0.1`, `::1`, `localhost`)."""
    h = host.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def resolve_env_placeholders(obj: Any, env: Mapping[str, str]) -> Tuple[Any, List[str]]:
    """Recursively substitute `${ENV_VAR}` placeholders; collect any missing var names."""
    missing: List[str] = []

    def _walk(val: Any) -> Any:
        if isinstance(val, str):
            def _sub(match: re.Match[str]) -> str:
                name = match.group(1)
                if name in env and env[name] != "":
                    return str(env[name])
                if name not in missing:
                    missing.append(name)
                return match.group(0)
            return _ENV_PLACEHOLDER_RE.sub(_sub, val)
        if isinstance(val, list):
            return [_walk(x) for x in val]
        if isinstance(val, dict):
            return {k: _walk(v) for k, v in val.items()}
        return val

    return _walk(obj), missing


def _load_json(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path.name}")
    return data


def build_gateway_from_config_dir(
    config_dir: Union[str, Path],
    *,
    env: Optional[Mapping[str, str]] = None,
    host: str = "127.0.0.1",
    port: int = 8787,
    unix_socket: Optional[str] = None,
    budget_db: Optional[str] = None,
    allow_unbudgeted: bool = False,
    allow_unauth_loopback: bool = False,
    enable_sse: bool = True,
) -> Tuple[Optional[GatewayV2Dispatcher], GatewayServeValidationResult]:
    """
    Validate a ZeroStack config directory and build a `GatewayV2Dispatcher`.
    Returns `(dispatcher_or_None, validation_result)` — fails closed on non-loopback
    binds or unresolved `${ENV_VAR}` placeholders.
    """
    cfg_path = Path(config_dir).resolve()
    env_map: Mapping[str, str] = os.environ if env is None else env
    errors: List[str] = []
    warnings: List[str] = []
    unresolved: List[str] = []

    if not unix_socket and not is_loopback_host(host):
        raise ValueError(f"Non-loopback gateway bind refused: {host!r} (use 127.0.0.1, ::1, localhost, or --unix-socket)")

    if not cfg_path.is_dir():
        errors.append(f"Config directory does not exist: {cfg_path}")
        return None, GatewayServeValidationResult(
            ready=False, config_dir=str(cfg_path), host=host, port=port, unix_socket=unix_socket,
            routes_loaded=0, egress_rules_loaded=0, sse_enabled=enable_sse, budget_enabled=False,
            unresolved_env_vars=(), errors=tuple(errors), warnings=tuple(warnings),
        )

    ret_file = cfg_path / "retention_policy.json"
    if not ret_file.exists():
        errors.append("Missing required retention_policy.json (run `zerostack init --level 0+`)")
        return None, GatewayServeValidationResult(
            ready=False, config_dir=str(cfg_path), host=host, port=port, unix_socket=unix_socket,
            routes_loaded=0, egress_rules_loaded=0, sse_enabled=enable_sse, budget_enabled=False,
            unresolved_env_vars=(), errors=tuple(errors), warnings=tuple(warnings),
        )

    ret_raw, ret_missing = resolve_env_placeholders(_load_json(ret_file), env_map)
    for m in ret_missing:
        if m not in unresolved:
            unresolved.append(m)

    attestations: List[RetentionAttestation] = []
    route_urls: Dict[str, str] = {}
    route_provider_env: Dict[str, str] = {}
    now_ms = int(time.time() * 1000)
    for r in ret_raw.get("routes", []):
        if not isinstance(r, dict):
            continue
        rid = str(r.get("route_id") or "")
        proto = str(r.get("protocol") or "openai")
        provider = str(r.get("provider") or proto)
        model = str(r.get("model") or "")
        acct = str(r.get("account_or_project") or "")
        att_ref = str(r.get("zdr_contractual_attestation_ref") or "")
        endpoint = str(r.get("endpoint") or _DEFAULT_PROVIDER_URLS.get(proto, "/v1/chat/completions"))
        url = str(r.get("upstream_url") or _DEFAULT_PROVIDER_URLS.get(proto, ""))
        if not rid or not model:
            errors.append(f"Route entry missing route_id or model: {r!r}")
            continue
        if not url:
            errors.append(f"Route {rid!r} missing upstream_url")
            continue
        route_urls[rid] = url
        route_provider_env[rid] = str(r.get("api_key_env") or ("OPENAI_API_KEY" if proto == "openai" else "ANTHROPIC_API_KEY"))
        # Only build RetentionAttestation once placeholders are resolved
        if not ret_missing:
            attestations.append(
                RetentionAttestation(
                    route_id=rid,
                    provider=provider,
                    protocol=proto,
                    model=model,
                    account_or_project=acct,
                    region=str(r.get("region") or "us"),
                    endpoint=endpoint,
                    zdr_contractual_attestation_ref=att_ref or None,
                    verified_at_ms=now_ms,
                    expires_at_ms=now_ms + 30 * 24 * 60 * 60 * 1000,
                    owner=str(r.get("owner") or "platform-security"),
                    feature_eligibility=frozenset(r.get("feature_eligibility") or ("chat_completions", "streaming")),
                )
            )

    egress_rules: List[EgressRule] = []
    egress_file = cfg_path / "egress_policy.json"
    if egress_file.exists():
        eg_raw, eg_missing = resolve_env_placeholders(_load_json(egress_file), env_map)
        for m in eg_missing:
            if m not in unresolved:
                unresolved.append(m)
        if not eg_missing:
            for er in eg_raw.get("rules", []):
                if not isinstance(er, dict):
                    continue
                egress_rules.append(
                    EgressRule(
                        allowed_cidrs=tuple(er.get("allowed_cidrs") or ()),
                        allowed_hosts=tuple(er.get("allowed_hosts") or ()) or None,
                        allowed_ports=tuple(int(p) for p in (er.get("allowed_ports") or (443,))),
                        allow_http_plaintext=bool(er.get("allow_http_plaintext", False)),
                    )
                )
    else:
        warnings.append("No egress_policy.json found; outbound egress adapter will fail closed on empty rules unless added.")

    if unresolved:
        errors.append(f"Unresolved environment variable placeholder(s): {', '.join(unresolved)}")

    budget_enabled = bool(budget_db)
    if not budget_enabled and not allow_unbudgeted:
        warnings.append("No --budget-db provided; pass --budget-db <path> or --allow-unbudgeted when starting live server.")

    if unicodedata.unidata_version != UNICODE_VERSION_EXPECTED:
        warnings.append(
            f"Runtime Unicode version {unicodedata.unidata_version!r} differs from Rust zeroleak-rs pinned table "
            f"{UNICODE_VERSION_EXPECTED!r} (see CONFORMANCE_SPEC.md §3)."
        )

    if errors:
        return None, GatewayServeValidationResult(
            ready=False,
            config_dir=str(cfg_path),
            host=host,
            port=port,
            unix_socket=unix_socket,
            routes_loaded=len(route_urls),
            egress_rules_loaded=len(egress_rules),
            sse_enabled=enable_sse,
            budget_enabled=budget_enabled,
            unresolved_env_vars=tuple(unresolved),
            errors=tuple(errors),
            warnings=tuple(warnings),
        )

    retention_policy = RetentionPolicy(tuple(attestations))
    egress_policy = EgressPolicy(rules=tuple(egress_rules))
    egress_adapter = PinnedEgressHTTPAdapter(egress_policy)
    masker = ThreeRepMasker(zeroleak.ZeroLeak())

    def _route_selector(protocol: str, _body: Dict[str, Any]) -> str:
        for att in attestations:
            if att.protocol == protocol:
                return att.route_id
        return ""

    def _route_url_resolver(route_id: str) -> str:
        return route_urls[route_id]

    def _route_auth_headers(route_id: str) -> Dict[str, str]:
        key_env = route_provider_env.get(route_id, "OPENAI_API_KEY")
        val = env_map.get(key_env, "")
        if not val:
            return {}
        if key_env == "ANTHROPIC_API_KEY":
            return {"x-api-key": val, "anthropic-version": "2023-06-01"}
        return {"Authorization": f"Bearer {val}"}

    stream_transport = (
        make_pinned_sse_stream_transport(egress_adapter, _route_url_resolver, _route_auth_headers)
        if enable_sse
        else None
    )

    stream_hooks = None
    reserve_fn = None
    if budget_db:
        ledger = BudgetLedgerV2(budget_db, single_coordinator=True)
        stream_hooks = {
            "reserve": lambda est, rid, _id: ledger.reserve({"org": "default"}, max(1, int(est))).reservation_id,
            "dispatch": lambda tok, rid, _id: ledger.mark_dispatched(tok, audit_intent={"route": rid}),
            "release": lambda tok: ledger.release(tok),
            "settle": lambda tok, events: ledger.settle(
                tok, max(1, len(events) if isinstance(events, (list, tuple)) else 1)
            ),
            "mark_unknown_outcome": lambda tok, reason: ledger.mark_unknown_outcome(tok, str(reason)),
        }
        reserve_fn = lambda est, rid, _id: bool(ledger.reserve({"org": "default"}, max(1, int(est))))

    dispatcher = GatewayV2Dispatcher(
        retention_policy=retention_policy,
        egress_policy=egress_policy,
        egress_adapter=egress_adapter,
        route_selector=_route_selector,
        route_url_resolver=_route_url_resolver,
        route_auth_headers_resolver=_route_auth_headers,
        stream_transport=stream_transport,
        stream_accounting_hooks=stream_hooks,
        reserve_attempt_fn=reserve_fn,
        masker=masker,
        require_auth=not allow_unauth_loopback,
        allow_unbudgeted=allow_unbudgeted or not budget_enabled,
        transport_enforces_egress=True,
        clock_ms=lambda: int(time.time() * 1000),
    )

    return dispatcher, GatewayServeValidationResult(
        ready=True,
        config_dir=str(cfg_path),
        host=host,
        port=port,
        unix_socket=unix_socket,
        routes_loaded=len(attestations),
        egress_rules_loaded=len(egress_rules),
        sse_enabled=enable_sse,
        budget_enabled=budget_enabled,
        unresolved_env_vars=(),
        errors=(),
        warnings=tuple(warnings),
    )


def serve_gateway(
    config_dir: Union[str, Path],
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    unix_socket: Optional[str] = None,
    budget_db: Optional[str] = None,
    allow_unbudgeted: bool = False,
    allow_unauth_loopback: bool = False,
    enable_sse: bool = True,
) -> None:
    """Start `PrivateGatewayV2Server` on loopback/UDS until SIGINT/SIGTERM."""
    dispatcher, val = build_gateway_from_config_dir(
        config_dir,
        host=host,
        port=port,
        unix_socket=unix_socket,
        budget_db=budget_db,
        allow_unbudgeted=allow_unbudgeted,
        allow_unauth_loopback=allow_unauth_loopback,
        enable_sse=enable_sse,
    )
    if not val.ready or dispatcher is None:
        raise RuntimeError(f"Gateway config not ready: {list(val.errors)}")
    server = PrivateGatewayV2Server(dispatcher, host=host, port=port, uds_path=unix_socket)
    server.start()
    stop_flag = {"stop": False}

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_flag["stop"] = True

    signal.signal(signal.SIGINT, _on_sig)
    signal.signal(signal.SIGTERM, _on_sig)
    try:
        while not stop_flag["stop"]:
            time.sleep(0.25)
    finally:
        server.stop()


__all__ = [
    "GatewayServeValidationResult",
    "is_loopback_host",
    "resolve_env_placeholders",
    "build_gateway_from_config_dir",
    "serve_gateway",
]
